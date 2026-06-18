package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/agenticraptor/localproof/internal/receipt"
)

// maxReceiptBytes bounds how much of a receipt file we will read. Receipts are
// small; this guards against a malformed or hostile multi-gigabyte file.
const maxReceiptBytes = 32 << 20 // 32 MiB

// readReceiptFile reads a receipt from disk with a size bound and parses it.
func readReceiptFile(path string) (*receipt.Receipt, error) {
	f, err := os.Open(path) //nolint:gosec // path is provided by the user by design
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxReceiptBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxReceiptBytes {
		return nil, fmt.Errorf("receipt file is too large (> %d bytes)", maxReceiptBytes)
	}
	r, err := receipt.Unmarshal(data)
	if err != nil {
		return nil, fmt.Errorf("parse receipt: %w", err)
	}
	return r, nil
}
