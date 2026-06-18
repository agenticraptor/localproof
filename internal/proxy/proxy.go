// Package proxy implements localproof's capture engine: a tiny loopback proxy
// that a wrapped program is pointed at via proxy environment variables. It
// understands HTTP, HTTP CONNECT (HTTPS tunnels), and SOCKS5, records every
// connection attempt, and either blocks it (the default, proving nothing left
// the machine) or forwards and measures it (observe mode).
//
// The proxy always binds to loopback and never makes a connection of its own
// unless a destination is explicitly allowed.
package proxy

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agenticraptor/localproof/internal/receipt"
)

// Policy controls what the proxy does with each connection attempt.
type Policy struct {
	// Block denies egress by default. When false, the proxy forwards traffic
	// (observe mode).
	Block bool
	// Allow lists hosts that are forwarded even when Block is true. Matching is
	// exact or by dot-suffix (".example.com" matches "api.example.com").
	Allow []string
}

func (p Policy) allowed(host string) bool {
	if strings.TrimSpace(host) == "" {
		return false // never forward to an empty/unparseable destination
	}
	if !p.Block {
		return true
	}
	host = strings.ToLower(host)
	for _, a := range p.Allow {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" {
			continue
		}
		if host == a {
			return true
		}
		// A leading-dot entry (".example.com") also matches subdomains.
		if strings.HasPrefix(a, ".") && strings.HasSuffix(host, a) {
			return true
		}
	}
	return false
}

// Proxy is a running capture proxy.
type Proxy struct {
	policy  Policy
	start   time.Time
	onEvent func(receipt.Event)
	dialer  *net.Dialer

	ln net.Listener
	wg sync.WaitGroup

	mu     sync.Mutex
	seq    int
	events []receipt.Event
	conns  map[net.Conn]struct{} // in-flight connections, for forced shutdown
}

// New creates a proxy with the given policy. start anchors event timestamps;
// onEvent (optional) is called as each completed event is recorded.
func New(policy Policy, start time.Time, onEvent func(receipt.Event)) *Proxy {
	return &Proxy{
		policy:  policy,
		start:   start,
		onEvent: onEvent,
		dialer:  &net.Dialer{Timeout: 10 * time.Second},
		conns:   make(map[net.Conn]struct{}),
	}
}

// Listen binds the proxy to a loopback address (use ":0" host as "127.0.0.1").
func (p *Proxy) Listen() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	p.ln = ln
	return nil
}

// Addr returns the host:port the proxy is listening on.
func (p *Proxy) Addr() string {
	if p.ln == nil {
		return ""
	}
	return p.ln.Addr().String()
}

// ProxyURL returns the http://host:port form for proxy environment variables.
func (p *Proxy) ProxyURL() string { return "http://" + p.Addr() }

// SOCKSURL returns the socks5://host:port form for ALL_PROXY-style variables.
func (p *Proxy) SOCKSURL() string { return "socks5://" + p.Addr() }

// Serve accepts connections until Close is called.
func (p *Proxy) Serve() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return // listener closed
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.handle(conn)
		}()
	}
}

// Close stops accepting, forcibly unblocks any in-flight connections, and waits
// for their handlers to finish. Forcing connections closed ensures Close never
// hangs on a long-lived tunnel (e.g. an observed connection the program left
// open), so the receipt is always written.
func (p *Proxy) Close() error {
	var err error
	if p.ln != nil {
		err = p.ln.Close()
	}
	p.mu.Lock()
	for c := range p.conns {
		_ = c.SetDeadline(time.Now()) // interrupt blocked reads/writes
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
	return err
}

// Events returns a copy of the recorded events in observation order.
func (p *Proxy) Events() []receipt.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]receipt.Event, len(p.events))
	copy(out, p.events)
	return out
}

// record finalizes and stores an event, assigning its sequence and offset.
// The host and detail come from the wrapped (untrusted) program, so they are
// sanitized to strip any terminal-escape sequences before being stored or shown.
func (p *Proxy) record(e receipt.Event) {
	e.Host = receipt.SafeString(e.Host, 253) // max DNS name length
	e.Detail = receipt.SafeString(e.Detail, 256)
	p.mu.Lock()
	p.seq++
	e.Seq = p.seq
	e.OffsetMS = time.Since(p.start).Milliseconds()
	p.events = append(p.events, e)
	cb := p.onEvent
	p.mu.Unlock()
	if cb != nil {
		cb(e)
	}
}

func (p *Proxy) handle(conn net.Conn) {
	p.mu.Lock()
	p.conns[conn] = struct{}{}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.conns, conn)
		p.mu.Unlock()
		_ = conn.Close()
	}()
	br := bufio.NewReader(conn)

	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 { // SOCKS5 version byte
		p.handleSOCKS5(conn, br)
		return
	}
	p.handleHTTP(conn, br)
}

// ---- HTTP / CONNECT ----

func (p *Proxy) handleHTTP(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		host, port := splitHostPort(req.Host, 443)
		p.bridge(conn, br, "https", host, port, "CONNECT "+req.Host, true)
		return
	}

	// Absolute-form request: an ordinary HTTP forward proxy request.
	host, port := splitHostPort(req.URL.Host, 80)
	detail := req.Method + " " + req.URL.String()

	if !p.policy.allowed(host) {
		writeHTTPBlocked(conn)
		p.record(receipt.Event{
			Protocol: "http", Host: host, Port: port,
			Action: receipt.ActionBlocked, Detail: detail,
		})
		return
	}
	p.forwardHTTP(conn, req, host, port, detail)
}

// forwardHTTP relays a plain HTTP request to its destination (observe/allow).
func (p *Proxy) forwardHTTP(conn net.Conn, req *http.Request, host string, port int, detail string) {
	up, err := p.dialer.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		p.record(receipt.Event{
			Protocol: "http", Host: host, Port: port,
			Action: receipt.ActionFailed, Detail: "dial failed: " + err.Error(),
		})
		writeHTTPGatewayError(conn)
		return
	}
	defer func() { _ = up.Close() }()

	// Strip hop-by-hop headers and force the upstream to close after responding
	// so we reliably see EOF (no lingering keep-alive connection).
	for _, h := range []string{"Proxy-Connection", "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		req.Header.Del(h)
	}
	req.Header.Set("Connection", "close")

	var out, in int64
	reqLine := fmt.Sprintf("%s %s HTTP/1.1\r\n", req.Method, originURI(req))
	cw := &countWriter{w: up, n: &out}
	if _, err := io.WriteString(cw, reqLine); err == nil {
		if req.Host != "" {
			_, _ = io.WriteString(cw, "Host: "+req.Host+"\r\n")
		}
		_ = req.Header.Write(cw)
		_, _ = io.WriteString(cw, "\r\n")
		if req.Body != nil {
			_, _ = io.Copy(cw, req.Body)
			_ = req.Body.Close()
		}
	}
	_ = up.SetReadDeadline(time.Now().Add(30 * time.Second))
	_, _ = io.Copy(&countWriter{w: conn, n: &in}, up)

	p.record(receipt.Event{
		Protocol: "http", Host: host, Port: port,
		Action: receipt.ActionAllowed, BytesOut: out, BytesIn: in, Detail: detail,
	})
}

// bridge handles a tunnel (CONNECT or SOCKS) once the destination is known.
// proto is "https" or "socks5"; established reports the verb used.
func (p *Proxy) bridge(conn net.Conn, br *bufio.Reader, proto, host string, port int, detail string, isCONNECT bool) {
	if !p.policy.allowed(host) {
		if isCONNECT {
			writeHTTPBlocked(conn)
		}
		p.record(receipt.Event{
			Protocol: proto, Host: host, Port: port,
			Action: receipt.ActionBlocked, Detail: detail,
		})
		return
	}

	up, err := p.dialer.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		if isCONNECT {
			writeHTTPGatewayError(conn)
		}
		p.record(receipt.Event{
			Protocol: proto, Host: host, Port: port,
			Action: receipt.ActionFailed, Detail: "dial failed: " + err.Error(),
		})
		return
	}
	defer func() { _ = up.Close() }()

	if isCONNECT {
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
	}

	out, in := pipe(conn, br, up)
	p.record(receipt.Event{
		Protocol: proto, Host: host, Port: port,
		Action: receipt.ActionAllowed, BytesOut: out, BytesIn: in, Detail: detail,
	})
}

// ---- SOCKS5 ----

func (p *Proxy) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	// Greeting: VER, NMETHODS, METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	nmethods := int(hdr[1])
	if _, err := io.CopyN(io.Discard, br, int64(nmethods)); err != nil {
		return
	}
	// Reply: VER=5, METHOD=0 (no auth).
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
	rh := make([]byte, 4)
	if _, err := io.ReadFull(br, rh); err != nil {
		return
	}
	var host string
	switch rh[3] {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03: // domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 0x04: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		_, _ = conn.Write(socksReply(0x08)) // address type not supported
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb))
	detail := fmt.Sprintf("SOCKS5 CONNECT %s", net.JoinHostPort(host, strconv.Itoa(port)))

	if rh[1] != 0x01 { // only CONNECT is supported
		_, _ = conn.Write(socksReply(0x07)) // command not supported
		p.record(receipt.Event{Protocol: "socks5", Host: host, Port: port, Action: receipt.ActionBlocked, Detail: "unsupported SOCKS command"})
		return
	}

	if !p.policy.allowed(host) {
		_, _ = conn.Write(socksReply(0x02)) // connection not allowed by ruleset
		p.record(receipt.Event{Protocol: "socks5", Host: host, Port: port, Action: receipt.ActionBlocked, Detail: detail})
		return
	}

	up, err := p.dialer.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		_, _ = conn.Write(socksReply(0x05)) // connection refused
		p.record(receipt.Event{Protocol: "socks5", Host: host, Port: port, Action: receipt.ActionFailed, Detail: "dial failed: " + err.Error()})
		return
	}
	defer func() { _ = up.Close() }()

	if _, err := conn.Write(socksReply(0x00)); err != nil { // succeeded
		return
	}
	out, in := pipe(conn, br, up)
	p.record(receipt.Event{Protocol: "socks5", Host: host, Port: port, Action: receipt.ActionAllowed, BytesOut: out, BytesIn: in, Detail: detail})
}

// socksReply builds a minimal SOCKS5 reply with a zero bind address.
func socksReply(code byte) []byte {
	return []byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
}

// ---- helpers ----

// pipe copies bytes in both directions between the client (reading from br to
// preserve any buffered bytes) and the upstream, returning bytes sent and
// received.
func pipe(client net.Conn, br *bufio.Reader, up net.Conn) (out, in int64) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(&countWriter{w: up, n: &out}, br)
		if c, ok := up.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(&countWriter{w: client, n: &in}, up)
		done <- struct{}{}
	}()
	<-done
	<-done
	return atomic.LoadInt64(&out), atomic.LoadInt64(&in)
}

type countWriter struct {
	w io.Writer
	n *int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	atomic.AddInt64(c.n, int64(n))
	return n, err
}

func writeHTTPBlocked(conn net.Conn) {
	const body = "blocked by localproof\n"
	_, _ = fmt.Fprintf(conn,
		"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\nX-Localproof: blocked\r\n\r\n%s",
		len(body), body)
}

func writeHTTPGatewayError(conn net.Conn) {
	const body = "localproof: upstream dial failed\n"
	_, _ = fmt.Fprintf(conn,
		"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body)
}

// splitHostPort parses "host:port" or "host", returning the default port when
// none is present.
func splitHostPort(hostport string, def int) (string, int) {
	if hostport == "" {
		return "", def
	}
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return strings.Trim(hostport, "[]"), def
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return host, def
	}
	return host, port
}

// originURI returns the path+query form of a proxied absolute URL.
func originURI(req *http.Request) string {
	u := *req.URL
	u.Scheme = ""
	u.Host = ""
	uri := u.RequestURI()
	if uri == "" {
		uri = "/"
	}
	return uri
}
