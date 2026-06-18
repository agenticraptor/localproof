package sandbox

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/agenticraptor/localproof/internal/proxy"
	"github.com/agenticraptor/localproof/internal/receipt"
)

// TestHelperProcess is not a real test; it is re-executed by the tests below as
// the "wrapped program". Its behavior is selected by an environment variable.
func TestHelperProcess(t *testing.T) {
	switch os.Getenv("LP_HELPER_MODE") {
	case "phone":
		// Attempt to call out; the default transport honors HTTP_PROXY, so the
		// request is routed to localproof's capture proxy.
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get("http://capture.localproof.test/ping")
		if err == nil && resp != nil {
			_ = resp.Body.Close()
		}
		os.Exit(0)
	case "exit7":
		os.Exit(7)
	default:
		// Not running as a helper; behave as a normal (no-op) test.
		return
	}
}

func helperCommand() []string {
	return []string{os.Args[0], "-test.run=^TestHelperProcess$"}
}

func TestRunBlocksEgress(t *testing.T) {
	res, err := Run(context.Background(), Options{
		Command: helperCommand(),
		BaseEnv: append(os.Environ(), "LP_HELPER_MODE=phone"),
		Policy:  proxy.Policy{Block: true},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Errorf("exit code = %d, want 0", res.ExitCode)
	}
	if res.Enforcement != receipt.EnforcementProxy {
		t.Errorf("enforcement = %q, want %q", res.Enforcement, receipt.EnforcementProxy)
	}

	var blocked bool
	for _, e := range res.Events {
		if e.Host == "capture.localproof.test" && e.Action == receipt.ActionBlocked {
			blocked = true
			if e.BytesOut != 0 {
				t.Errorf("blocked attempt leaked %d bytes", e.BytesOut)
			}
		}
	}
	if !blocked {
		t.Errorf("expected a blocked attempt to capture.localproof.test; events = %+v", res.Events)
	}
}

func TestRunPropagatesExitCode(t *testing.T) {
	res, err := Run(context.Background(), Options{
		Command: helperCommand(),
		BaseEnv: append(os.Environ(), "LP_HELPER_MODE=exit7"),
		Policy:  proxy.Policy{Block: true},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.ExitCode != 7 {
		t.Errorf("exit code = %d, want 7", res.ExitCode)
	}
}

func TestRunMissingCommand(t *testing.T) {
	_, err := Run(context.Background(), Options{
		Command: []string{"this-binary-should-not-exist-localproof"},
		Policy:  proxy.Policy{Block: true},
	})
	if err == nil {
		t.Error("expected an error when the command cannot be started")
	}
}
