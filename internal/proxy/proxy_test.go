package proxy

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/agenticraptor/localproof/internal/receipt"
)

// startProxy starts a proxy with the given policy and returns it plus an HTTP
// client configured to use it. The caller must Close the proxy.
func startProxy(t *testing.T, policy Policy) (*Proxy, *http.Client) {
	t.Helper()
	p := New(policy, time.Now(), nil)
	if err := p.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	go p.Serve()
	purl, _ := url.Parse(p.ProxyURL())
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(purl)},
	}
	return p, client
}

func TestBlockHTTP(t *testing.T) {
	p, client := startProxy(t, Policy{Block: true})
	resp, err := client.Get("http://blocked.example.test/path")
	if err != nil {
		t.Fatalf("request errored unexpectedly: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
	_ = resp.Body.Close()
	_ = p.Close()

	events := p.Events()
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	e := events[0]
	if e.Action != receipt.ActionBlocked || e.Host != "blocked.example.test" || e.Port != 80 {
		t.Errorf("unexpected event: %+v", e)
	}
	if e.BytesOut != 0 {
		t.Errorf("blocked request leaked %d bytes", e.BytesOut)
	}
}

func TestObserveHTTPForwards(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello from upstream")
	}))
	defer upstream.Close()

	p, client := startProxy(t, Policy{Block: false})
	resp, err := client.Get(upstream.URL + "/")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = p.Close()

	if !strings.Contains(string(body), "hello from upstream") {
		t.Errorf("body = %q, want upstream content", body)
	}
	events := p.Events()
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Action != receipt.ActionAllowed {
		t.Errorf("action = %s, want allowed", events[0].Action)
	}
	if events[0].BytesIn == 0 {
		t.Error("expected bytes to be counted on a forwarded response")
	}
}

func TestBlockCONNECT(t *testing.T) {
	p, client := startProxy(t, Policy{Block: true})
	// An HTTPS request triggers a CONNECT; blocking it should surface an error.
	_, err := client.Get("https://blocked.example.test/")
	if err == nil {
		t.Error("expected an error when CONNECT is blocked")
	}
	_ = p.Close()

	events := p.Events()
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Protocol != "https" || events[0].Action != receipt.ActionBlocked {
		t.Errorf("unexpected event: %+v", events[0])
	}
}

func TestAllowlistForwards(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	defer upstream.Close()

	host, _, _ := net.SplitHostPort(strings.TrimPrefix(upstream.URL, "http://"))
	p, client := startProxy(t, Policy{Block: true, Allow: []string{host}})
	resp, err := client.Get(upstream.URL + "/")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if resp.StatusCode != http.StatusTeapot {
		t.Errorf("status = %d, want 418 (allowlisted host should be forwarded)", resp.StatusCode)
	}
	_ = resp.Body.Close()
	_ = p.Close()

	if got := p.Events(); len(got) != 1 || got[0].Action != receipt.ActionAllowed {
		t.Errorf("expected one allowed event, got %+v", got)
	}
}

func TestBlockSOCKS5(t *testing.T) {
	p := New(Policy{Block: true}, time.Now(), nil)
	if err := p.Listen(); err != nil {
		t.Fatal(err)
	}
	go p.Serve()
	defer func() { _ = p.Close() }()

	conn, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	// Greeting: VER=5, 1 method, NO-AUTH.
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("bad method reply: %v", reply)
	}

	// CONNECT to example.test:443 by domain name.
	host := "example.test"
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, []byte(host)...)
	req = binary.BigEndian.AppendUint16(req, 443)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}

	connectReply := make([]byte, 10)
	if _, err := io.ReadFull(conn, connectReply); err != nil {
		t.Fatal(err)
	}
	// REP byte (index 1) 0x02 = connection not allowed by ruleset.
	if connectReply[1] != 0x02 {
		t.Errorf("SOCKS reply code = %d, want 2 (blocked)", connectReply[1])
	}

	// Give the handler a moment to record, then verify.
	_ = p.Close()
	events := p.Events()
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Protocol != "socks5" || events[0].Host != host || events[0].Port != 443 {
		t.Errorf("unexpected event: %+v", events[0])
	}
}

func TestSOCKS5HostnameSanitized(t *testing.T) {
	p := New(Policy{Block: true}, time.Now(), nil)
	if err := p.Listen(); err != nil {
		t.Fatal(err)
	}
	go p.Serve()
	defer func() { _ = p.Close() }()

	conn, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadFull(conn, make([]byte, 2))

	// A hostname carrying an ANSI escape sequence — a terminal-injection attempt.
	host := "evil.com\x1b[2Jpwned"
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, []byte(host)...)
	req = binary.BigEndian.AppendUint16(req, 1337)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadFull(conn, make([]byte, 10))

	_ = p.Close()
	events := p.Events()
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if strings.ContainsRune(events[0].Host, 0x1b) {
		t.Errorf("recorded host still contains an escape byte: %q", events[0].Host)
	}
}

func TestPolicyAllowedMatching(t *testing.T) {
	pol := Policy{Block: true, Allow: []string{"example.com", ".internal"}}
	cases := map[string]bool{
		"example.com":     true,
		"api.example.com": false, // exact match only, not subdomain of example.com
		"db.internal":     true,  // dot-suffix matches
		"internal":        false,
		"evil.com":        false,
	}
	for host, want := range cases {
		if got := pol.allowed(host); got != want {
			t.Errorf("allowed(%q) = %v, want %v", host, got, want)
		}
	}
	if !(Policy{Block: false}).allowed("anything.com") {
		t.Error("observe mode should allow everything")
	}
}
