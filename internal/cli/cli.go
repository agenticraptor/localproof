// Package cli wires the localproof command-line interface together.
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/agenticraptor/localproof/internal/buildinfo"
	"github.com/agenticraptor/localproof/internal/sandbox"
)

// exitError carries a specific process exit code (e.g. the wrapped program's)
// up to Execute without being printed as an error.
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit code %d", e.code) }

// Execute runs the root command and returns a process exit code.
func Execute() int {
	// When localproof re-executes itself inside a network namespace, hand off
	// before cobra ever sees the arguments.
	if sandbox.IsSandboxedChild(os.Args) {
		sandbox.RunSandboxedChild(os.Args)
		return 0 // unreachable; RunSandboxedChild exits
	}
	// Hidden no-op used by `doctor` to probe namespace support: if we got here,
	// the parent's clone into new namespaces succeeded.
	if len(os.Args) > 1 && os.Args[1] == "__nsprobe" {
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := newRootCmd().ExecuteContext(ctx)
	if err == nil {
		return 0
	}
	var ee exitError
	if errors.As(err, &ee) {
		return ee.code // wrapped program's exit code; already reported via summary
	}
	fmt.Fprintln(os.Stderr, "error:", err)
	return 1
}

func newRootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "localproof",
		Short: "Prove a tool sent nothing to the internet — with a signed network receipt",
		Long: `localproof runs any program inside a network-monitored sandbox and prints a
signed "privacy receipt": every connection it tried to make, and whether a
single byte was allowed to leave your machine.

  localproof run -- <command>     run a command and capture its network activity
  localproof verify <receipt>     check a receipt's signature and integrity
  localproof badge --receipt ...  render an SVG "no data sent" badge
  localproof keygen               create a signing key
  localproof doctor               check platform capabilities

By default every outbound connection is blocked, so the receipt proves what a
tool tried to do without letting it actually phone home. On Linux, add
--isolate to enforce this with a network namespace the program cannot escape.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       buildinfo.Version,
	}
	cmd.SetVersionTemplate("{{.Name}} {{.Version}}\n")

	cmd.AddCommand(
		newRunCmd(),
		newVerifyCmd(),
		newBadgeCmd(),
		newKeygenCmd(),
		newDoctorCmd(),
		newVersionCmd(),
	)
	return cmd
}

// isTTY reports whether f is an interactive terminal.
func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
