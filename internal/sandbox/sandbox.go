// Package sandbox runs a program with its network traffic routed through
// localproof's capture proxy and returns the recorded events plus the exit
// code. On Linux it can additionally confine the program to a network namespace
// with no external route, making the "nothing was sent" guarantee airtight even
// for programs that ignore proxy environment variables.
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/agenticraptor/localproof/internal/proxy"
	"github.com/agenticraptor/localproof/internal/receipt"
)

// ErrIsolateUnsupported is returned when network-namespace isolation is
// requested on a platform that does not support it.
var ErrIsolateUnsupported = errors.New("network-namespace isolation is only available on Linux")

// Options configures a sandboxed run.
type Options struct {
	Command []string     // program and arguments (Command[0] is the binary)
	Policy  proxy.Policy // egress policy
	Isolate bool         // Linux: confine to a network namespace (airtight)

	Stdin   *os.File
	Stdout  *os.File
	Stderr  *os.File
	BaseEnv []string            // environment to start from (defaults to os.Environ)
	OnEvent func(receipt.Event) // optional live callback
}

// Result is the outcome of a sandboxed run.
type Result struct {
	Events      []receipt.Event
	ExitCode    int
	Enforcement string
	Started     time.Time
	Finished    time.Time
}

// Run executes opts.Command and returns the captured events and exit code. A
// non-nil error means localproof itself failed (e.g. the program could not be
// started); a program that ran but exited non-zero is reported via
// Result.ExitCode, not an error.
func Run(ctx context.Context, opts Options) (Result, error) {
	if len(opts.Command) == 0 {
		return Result{}, errors.New("no command given")
	}
	start := time.Now()
	if opts.Isolate {
		return runIsolated(ctx, opts, start)
	}
	return runProxy(ctx, opts, start)
}

// runProxy is the cross-platform path: start the proxy, point the child at it
// via environment variables, and run it. It is also reused inside the Linux
// network namespace by the sandboxed child.
func runProxy(ctx context.Context, opts Options, start time.Time) (Result, error) {
	p := proxy.New(opts.Policy, start, opts.OnEvent)
	if err := p.Listen(); err != nil {
		return Result{}, fmt.Errorf("start capture proxy: %w", err)
	}
	go p.Serve()
	defer func() { _ = p.Close() }()

	cmd := exec.CommandContext(ctx, opts.Command[0], opts.Command[1:]...) //nolint:gosec // wrapping an arbitrary command is the whole point
	cmd.Stdin = stdinOr(opts.Stdin)
	cmd.Stdout = stdoutOr(opts.Stdout)
	cmd.Stderr = stderrOr(opts.Stderr)
	cmd.Env = proxyEnv(baseEnv(opts.BaseEnv), p)

	exitCode, err := runCmd(cmd)
	if err != nil {
		return Result{}, err
	}
	_ = p.Close()

	return Result{
		Events:      p.Events(),
		ExitCode:    exitCode,
		Enforcement: receipt.EnforcementProxy,
		Started:     start,
		Finished:    time.Now(),
	}, nil
}

// runCmd runs cmd and returns its exit code. A failure to start (binary not
// found, permission denied) is returned as an error; a non-zero exit is not.
func runCmd(cmd *exec.Cmd) (int, error) {
	return exitCodeFrom(cmd.Run(), cmd)
}

// waitCmd waits on an already-started command and returns its exit code.
func waitCmd(cmd *exec.Cmd) (int, error) {
	return exitCodeFrom(cmd.Wait(), cmd)
}

// exitCodeFrom maps a Run/Wait error to an exit code. A non-zero program exit
// is not treated as an error; only a failure to start/wait is.
func exitCodeFrom(err error, cmd *exec.Cmd) (int, error) {
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return 0, fmt.Errorf("run %s: %w", cmd.Path, err)
}

// proxyEnv returns env with any pre-existing proxy variables removed and
// localproof's proxy pointed at p. NO_PROXY is cleared so nothing is exempt.
func proxyEnv(env []string, p *proxy.Proxy) []string {
	drop := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
		"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
	}
	out := make([]string, 0, len(env)+10)
	for _, kv := range env {
		if k, _, ok := strings.Cut(kv, "="); ok && drop[k] {
			continue
		}
		out = append(out, kv)
	}
	httpURL := p.ProxyURL()
	socksURL := p.SOCKSURL()
	out = append(out,
		"HTTP_PROXY="+httpURL, "http_proxy="+httpURL,
		"HTTPS_PROXY="+httpURL, "https_proxy="+httpURL,
		"ALL_PROXY="+socksURL, "all_proxy="+socksURL,
		"NO_PROXY=", "no_proxy=",
		"LOCALPROOF_ACTIVE=1",
	)
	return out
}

func baseEnv(env []string) []string {
	if env != nil {
		return env
	}
	return os.Environ()
}

func stdinOr(f *os.File) *os.File {
	if f != nil {
		return f
	}
	return os.Stdin
}

func stdoutOr(f *os.File) *os.File {
	if f != nil {
		return f
	}
	return os.Stdout
}

func stderrOr(f *os.File) *os.File {
	if f != nil {
		return f
	}
	return os.Stderr
}

// Capabilities describes what enforcement modes are available on this host.
type Capabilities struct {
	Proxy       bool   // always true
	Isolate     bool   // Linux network-namespace isolation available
	IsolateNote string // human-readable explanation
}

// Probe reports the enforcement capabilities of the current platform.
func Probe() Capabilities {
	ok, note := isolateAvailable()
	return Capabilities{Proxy: true, Isolate: ok, IsolateNote: note}
}
