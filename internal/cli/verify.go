package cli

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/agenticraptor/localproof/internal/receipt"
)

func newVerifyCmd() *cobra.Command {
	var (
		pubKey     string
		pubKeyFile string
		quiet      bool
	)

	cmd := &cobra.Command{
		Use:   "verify <receipt.json>",
		Short: "Verify a receipt's signature and integrity",
		Long: `Verify checks that a receipt has not been modified since it was signed and that
its signature is valid. Pin an expected key with --pubkey or --pubkey-file to
prove a receipt was produced by a specific author.

Exit status is non-zero on any failure, so verify is safe to use in CI.`,
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(_ *cobra.Command, args []string) error {
			r, err := readReceiptFile(args[0])
			if err != nil {
				return err
			}

			var expected ed25519.PublicKey
			switch {
			case pubKey != "":
				expected, err = receipt.DecodePublicKey(pubKey)
			case pubKeyFile != "":
				var b []byte
				b, err = os.ReadFile(pubKeyFile) //nolint:gosec // path provided by the user
				if err == nil {
					expected, err = receipt.DecodePublicKey(string(b))
				}
			}
			if err != nil {
				return fmt.Errorf("read expected key: %w", err)
			}

			result, err := receipt.Verify(r, expected)
			if err != nil {
				if !quiet {
					fmt.Printf("✗ verification FAILED: %v\n", err)
				}
				return exitError{code: 1}
			}

			if quiet {
				return nil
			}
			fmt.Println("✓ receipt is valid")
			fmt.Printf("  signature   ed25519, intact\n")
			fmt.Printf("  signed by   %s\n", result.Fingerprint)
			fmt.Println()
			printReceiptFacts(r)
			return nil
		},
	}

	cmd.Flags().StringVar(&pubKey, "pubkey", "", "base64 public key the receipt must be signed by")
	cmd.Flags().StringVar(&pubKeyFile, "pubkey-file", "", "file containing the expected base64 public key")
	cmd.Flags().BoolVar(&quiet, "quiet", false, "print nothing; only set the exit status")
	return cmd
}

// printReceiptFacts prints the attested facts in a verify report.
func printReceiptFacts(r *receipt.Receipt) {
	b := r.Body
	fmt.Printf("  command     %s\n", joinCommand(b.Command))
	fmt.Printf("  mode        %s (%s)\n", receipt.SafeString(string(b.Mode), 32), receipt.SafeString(b.Enforcement, 32))
	fmt.Printf("  platform    %s\n", receipt.SafeString(b.Platform, 32))
	fmt.Printf("  exit code   %d\n", b.ExitCode)
	fmt.Printf("  attempts    %d (blocked %d, allowed %d, failed %d)\n",
		b.Summary.Attempts, b.Summary.Blocked, b.Summary.Allowed, b.Summary.Failed)
	fmt.Printf("  bytes out   %d\n", b.Summary.BytesOut)
	if len(b.Summary.DistinctHosts) > 0 {
		hosts := make([]string, len(b.Summary.DistinctHosts))
		for i, h := range b.Summary.DistinctHosts {
			hosts[i] = receipt.SafeString(h, 253)
		}
		fmt.Printf("  hosts       %s\n", strings.Join(hosts, ", "))
	}
	fmt.Println()
	noEgress := b.Summary.Allowed == 0 && b.Summary.BytesOut == 0
	switch {
	case noEgress && b.Enforcement == receipt.EnforcementNetns:
		fmt.Println("Verdict: ✓ no data left the machine — enforced by a Linux network namespace.")
	case noEgress:
		fmt.Println("Verdict: ✓ no egress was captured.")
		fmt.Println("  NOTE: this run used the cooperative proxy (proxy-env). A program that ignores")
		fmt.Println("  proxy settings and uses raw sockets could bypass capture. Only --isolate")
		fmt.Println("  (linux-netns) is an enforced guarantee — see the trust model in the docs.")
	default:
		fmt.Printf("Verdict: ▲ %d bytes were sent to %d host(s).\n", b.Summary.BytesOut, len(b.Summary.DistinctHosts))
	}
}

func joinCommand(cmd []string) string {
	out := ""
	for i, c := range cmd {
		if i > 0 {
			out += " "
		}
		out += receipt.SafeString(c, 256)
	}
	return out
}
