package cli

import (
	"crypto/ed25519"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/agenticraptor/localproof/internal/badge"
	"github.com/agenticraptor/localproof/internal/receipt"
)

func newBadgeCmd() *cobra.Command {
	var (
		receiptPath string
		out         string
		label       string
		message     string
		color       string
		pubKey      string
	)

	cmd := &cobra.Command{
		Use:   "badge",
		Short: "Render an SVG status badge from a receipt",
		Long: `Generate a self-contained SVG badge for your README. With --receipt the badge
content is derived from the receipt (green "no data sent" when nothing left the
machine). You can override any field with --label, --message, and --color.

Examples:
  localproof badge --receipt localproof-receipt.json -o badge.svg
  localproof badge --label localproof --message "100% local" --color brightgreen -o badge.svg`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(_ *cobra.Command, _ []string) error {
			var b badge.Badge
			if receiptPath != "" {
				r, err := readReceiptFile(receiptPath)
				if err != nil {
					return err
				}
				// A derived badge is only trustworthy if the receipt's signature
				// checks out; otherwise the badge says "unverified".
				verified := false
				if r.Signed() {
					var expected ed25519.PublicKey
					if pubKey != "" {
						expected, err = receipt.DecodePublicKey(pubKey)
						if err != nil {
							return fmt.Errorf("decode --pubkey: %w", err)
						}
					}
					if _, verr := receipt.Verify(r, expected); verr == nil {
						verified = true
					}
				}
				b = badge.FromReceipt(r, verified)
			} else if message == "" {
				return fmt.Errorf("provide --receipt to derive the badge, or --message to set it explicitly")
			}

			if label != "" {
				b.Label = label
			}
			if message != "" {
				b.Message = message
			}
			if color != "" {
				b.Color = color
			}

			svg := b.SVG()
			if out == "" || out == "-" {
				fmt.Print(svg)
				return nil
			}
			if err := os.WriteFile(out, []byte(svg), 0o644); err != nil { //nolint:gosec // badge is public by design
				return fmt.Errorf("write badge: %w", err)
			}
			fmt.Fprintf(os.Stderr, "badge written to %s\n", out)
			return nil
		},
	}

	cmd.Flags().StringVar(&receiptPath, "receipt", "", "receipt file to derive the badge from")
	cmd.Flags().StringVar(&pubKey, "pubkey", "", "require the receipt to be signed by this base64 public key")
	cmd.Flags().StringVarP(&out, "out", "o", "-", "output path (\"-\" for stdout)")
	cmd.Flags().StringVar(&label, "label", "", "left-hand label (default \"localproof\")")
	cmd.Flags().StringVar(&message, "message", "", "right-hand message (overrides the derived one)")
	cmd.Flags().StringVar(&color, "color", "", "named color (brightgreen, orange, blue, …) or #hex")
	return cmd
}
