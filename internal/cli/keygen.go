package cli

import (
	"crypto/ed25519"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/agenticraptor/localproof/internal/receipt"
)

func newKeygenCmd() *cobra.Command {
	var (
		out   string
		force bool
	)

	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Create an ed25519 signing key",
		Long: `Generate an ed25519 key used to sign receipts. By default the key is written to
your config directory (override with --out or the LOCALPROOF_KEY environment
variable). Share the printed public key so others can verify your receipts.`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(_ *cobra.Command, _ []string) error {
			path := out
			if path == "" {
				p, err := defaultKeyPath()
				if err != nil {
					return err
				}
				path = p
			}

			if force {
				_ = os.Remove(path)
			}

			key, err := receipt.GenerateKey()
			if err != nil {
				return err
			}
			if err := saveKey(path, key); err != nil {
				return err
			}

			pub := key.Public().(ed25519.PublicKey)
			fmt.Printf("wrote signing key to %s\n", path)
			fmt.Printf("public key:  %s\n", receipt.EncodePublicKey(pub))
			fmt.Printf("fingerprint: %s\n", receipt.Fingerprint(pub))
			fmt.Println()
			fmt.Println("Publish the public key (e.g. in your README) so anyone can verify your receipts:")
			fmt.Printf("  localproof verify receipt.json --pubkey %s\n", receipt.EncodePublicKey(pub))
			return nil
		},
	}

	cmd.Flags().StringVarP(&out, "out", "o", "", "where to write the key (default: config dir)")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite an existing key")
	return cmd
}
