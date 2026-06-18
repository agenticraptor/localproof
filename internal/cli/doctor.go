package cli

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"time"

	"github.com/spf13/cobra"

	"github.com/agenticraptor/localproof/internal/buildinfo"
	"github.com/agenticraptor/localproof/internal/proxy"
	"github.com/agenticraptor/localproof/internal/receipt"
	"github.com/agenticraptor/localproof/internal/sandbox"
)

func newDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:           "doctor",
		Short:         "Check platform capabilities and run a self-test",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runDoctor()
		},
	}
}

func runDoctor() error {
	fmt.Println(buildinfo.String())
	fmt.Printf("platform:   %s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Printf("privileges: %s\n", privilegeNote())
	fmt.Println()

	// Enforcement capabilities.
	caps := sandbox.Probe()
	fmt.Println("Enforcement:")
	fmt.Printf("  %s proxy capture (cross-platform)\n", mark(caps.Proxy))
	fmt.Printf("  %s network-namespace isolation — %s\n", mark(caps.Isolate), caps.IsolateNote)
	fmt.Println()

	// Signing key.
	fmt.Println("Signing key:")
	if path, err := defaultKeyPath(); err == nil {
		if key, err := loadKey(path); err == nil {
			pub := key.Public().(ed25519.PublicKey)
			fmt.Printf("  %s %s\n", mark(true), path)
			fmt.Printf("    fingerprint %s\n", receipt.Fingerprint(pub))
		} else {
			fmt.Printf("  %s no key yet (one is created on first `localproof run`, or run `localproof keygen`)\n", mark(false))
		}
	}
	fmt.Println()

	// Self-test: prove the proxy captures and blocks an outbound request.
	fmt.Println("Running capture self-test…")
	detail, err := proxySelfTest()
	if err != nil {
		fmt.Printf("  ✗ self-test failed: %v\n", err)
		return err
	}
	fmt.Printf("  ✓ %s\n", detail)
	fmt.Println()
	fmt.Println("All good. Try:  localproof run -- <your command>")
	return nil
}

// proxySelfTest starts the proxy in block mode and confirms it intercepts and
// blocks a request without letting it reach the network.
func proxySelfTest() (string, error) {
	p := proxy.New(proxy.Policy{Block: true}, time.Now(), nil)
	if err := p.Listen(); err != nil {
		return "", err
	}
	go p.Serve()

	purl, err := url.Parse(p.ProxyURL())
	if err != nil {
		_ = p.Close()
		return "", err
	}
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(purl)},
	}
	resp, reqErr := client.Get("http://selftest.localproof.invalid/")
	if resp != nil {
		_ = resp.Body.Close()
	}
	_ = p.Close() // waits for the handler so the event is recorded

	if reqErr != nil {
		return "", fmt.Errorf("request through proxy errored: %w", reqErr)
	}
	events := p.Events()
	if len(events) == 0 {
		return "", errors.New("no connection event was recorded")
	}
	e := events[0]
	if e.Action != receipt.ActionBlocked {
		return "", fmt.Errorf("expected a blocked attempt, got %q", e.Action)
	}
	return fmt.Sprintf("intercepted and blocked %s:%d (no bytes sent)", e.Host, e.Port), nil
}

func privilegeNote() string {
	if runtime.GOOS == "windows" {
		return "standard user"
	}
	if os.Geteuid() == 0 {
		return "elevated (root)"
	}
	return "standard user"
}

func mark(ok bool) string {
	if ok {
		return "✓"
	}
	return "✗"
}
