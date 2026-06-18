package cli

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/spf13/cobra"

	"github.com/agenticraptor/localproof/internal/badge"
	"github.com/agenticraptor/localproof/internal/buildinfo"
	"github.com/agenticraptor/localproof/internal/proxy"
	"github.com/agenticraptor/localproof/internal/receipt"
	"github.com/agenticraptor/localproof/internal/render"
	"github.com/agenticraptor/localproof/internal/sandbox"
)

func newRunCmd() *cobra.Command {
	var (
		observe  bool
		isolate  bool
		allow    []string
		out      string
		badgeOut string
		sign     bool
		keyPath  string
		quiet    bool
		noColor  bool
	)

	cmd := &cobra.Command{
		Use:   "run [flags] -- <command> [args...]",
		Short: "Run a command and capture every connection it attempts",
		Long: `Run a command with its network traffic routed through localproof and write a
signed privacy receipt.

By default all egress is blocked: the command runs, every connection attempt is
recorded, and nothing is allowed out. Use --observe to forward and measure
traffic instead, or --allow to permit specific hosts.

Examples:
  localproof run -- ./my-cli --help
  localproof run --isolate -- npx some-package        # airtight, Linux
  localproof run --observe -- curl https://example.com
  localproof run --allow registry.npmjs.org -- npm install
  localproof run --badge badge.svg -- ./build.sh`,
		Args:          cobra.MinimumNArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			color := !noColor && isTTY(os.Stderr)

			if observe && isolate {
				return fmt.Errorf("--observe cannot be combined with --isolate (an isolated namespace has no route to forward traffic to)")
			}
			if isolate && runtime.GOOS != "linux" {
				return fmt.Errorf("--isolate is only available on Linux; omit it to use the cross-platform proxy")
			}

			mode := receipt.ModeBlock
			if observe {
				mode = receipt.ModeObserve
			}

			// Resolve signing key (may create one on first use).
			var (
				signingKey   ed25519.PrivateKey
				keyCreated   bool
				resolvedPath string
			)
			if sign {
				key, path, created, err := resolveSigningKey(keyPath)
				if err != nil {
					return err
				}
				signingKey, resolvedPath, keyCreated = key, path, created
			}

			onEvent := func(e receipt.Event) {
				if !quiet {
					render.Line(os.Stderr, e, color)
				}
			}

			enforcement := receipt.EnforcementProxy
			if isolate {
				enforcement = receipt.EnforcementNetns
			}
			if !quiet {
				render.Header(os.Stderr, args, mode, enforcement, color)
			}

			res, err := sandbox.Run(cmd.Context(), sandbox.Options{
				Command: args,
				Policy:  proxy.Policy{Block: !observe, Allow: allow},
				Isolate: isolate,
				OnEvent: onEvent,
			})
			if err != nil {
				return err
			}

			r := buildReceipt(args, mode, res, allow)

			if sign {
				if err := receipt.Sign(r, signingKey); err != nil {
					return fmt.Errorf("sign receipt: %w", err)
				}
				if keyCreated && !quiet {
					fmt.Fprintf(os.Stderr, "\nlocalproof: created a new signing key at %s\n", resolvedPath)
				}
			}

			if out != "" {
				if err := writeReceipt(out, r); err != nil {
					return err
				}
			}
			if badgeOut != "" {
				// We just produced (and, when signing, signed) this receipt, so it
				// is verified by construction; an unsigned run yields an "unverified"
				// badge, which is the honest result.
				svg := badge.FromReceipt(r, sign && r.Signed()).SVG()
				if err := os.WriteFile(badgeOut, []byte(svg), 0o644); err != nil { //nolint:gosec // badge is public by design
					return fmt.Errorf("write badge: %w", err)
				}
			}

			if !quiet {
				render.Summary(os.Stderr, r, color)
				if out != "" {
					fmt.Fprintf(os.Stderr, "\nreceipt written to %s\n", out)
					fmt.Fprintf(os.Stderr, "verify it any time with:  localproof verify %s\n", out)
				}
			}

			if res.ExitCode != 0 {
				return exitError{code: res.ExitCode}
			}
			return nil
		},
	}

	cmd.Flags().SetInterspersed(false) // stop flag parsing at the wrapped command
	cmd.Flags().BoolVar(&observe, "observe", false, "forward and measure traffic instead of blocking it")
	cmd.Flags().BoolVar(&isolate, "isolate", false, "Linux: confine the program to a network namespace (airtight)")
	cmd.Flags().StringSliceVar(&allow, "allow", nil, "host(s) to permit even in block mode (repeatable; dot-suffix matches subdomains)")
	cmd.Flags().StringVarP(&out, "out", "o", "localproof-receipt.json", "write the receipt to this file (empty to skip)")
	cmd.Flags().StringVar(&badgeOut, "badge", "", "also write an SVG badge to this path")
	cmd.Flags().BoolVar(&sign, "sign", true, "sign the receipt with your ed25519 key")
	cmd.Flags().StringVar(&keyPath, "key", "", "signing key file (default: a key managed under your config dir)")
	cmd.Flags().BoolVar(&quiet, "quiet", false, "suppress the live view and summary (still writes the receipt)")
	cmd.Flags().BoolVar(&noColor, "no-color", false, "disable colored output")
	return cmd
}

// buildReceipt assembles a receipt from a sandbox result.
func buildReceipt(command []string, mode receipt.Mode, res sandbox.Result, allow []string) *receipt.Receipt {
	body := receipt.Body{
		Schema:      receipt.Schema,
		Tool:        "localproof",
		Version:     buildinfo.Version,
		Platform:    runtime.GOOS + "/" + runtime.GOARCH,
		Command:     command,
		Mode:        mode,
		Enforcement: res.Enforcement,
		Allowlist:   allow,
		StartedAt:   res.Started.UTC().Truncate(time.Millisecond),
		FinishedAt:  res.Finished.UTC().Truncate(time.Millisecond),
		DurationMS:  res.Finished.Sub(res.Started).Milliseconds(),
		ExitCode:    res.ExitCode,
		Events:      res.Events,
		Summary:     receipt.BuildSummary(res.Events),
	}
	return &receipt.Receipt{Body: body}
}

func writeReceipt(path string, r *receipt.Receipt) error {
	data, err := receipt.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil { //nolint:gosec // receipt is meant to be shared
		return fmt.Errorf("write receipt: %w", err)
	}
	return nil
}
