package cli

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/agenticraptor/localproof/internal/receipt"
)

// defaultKeyPath returns the path to the signing key, honoring LOCALPROOF_KEY
// and XDG_CONFIG_HOME.
func defaultKeyPath() (string, error) {
	if v := os.Getenv("LOCALPROOF_KEY"); v != "" {
		return v, nil
	}
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "localproof", "key"), nil
}

// loadKey reads a base64 ed25519 seed from path.
func loadKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path is user-provided by design
	if err != nil {
		return nil, err
	}
	return receipt.DecodePrivateKey(string(data))
}

// saveKey writes a private key seed to path with 0600 permissions, creating
// parent directories as needed. It refuses to overwrite an existing file.
func saveKey(path string, key ed25519.PrivateKey) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("key already exists at %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(receipt.EncodePrivateKey(key)+"\n"), 0o600)
}

// resolveSigningKey loads the signing key from keyPath (or the default path),
// creating a new key at the default path on first use. It returns the key and
// whether a new one was created.
func resolveSigningKey(keyPath string) (ed25519.PrivateKey, string, bool, error) {
	if keyPath != "" {
		key, err := loadKey(keyPath)
		if err != nil {
			return nil, keyPath, false, fmt.Errorf("load --key %s: %w", keyPath, err)
		}
		return key, keyPath, false, nil
	}

	path, err := defaultKeyPath()
	if err != nil {
		return nil, "", false, err
	}
	key, err := loadKey(path)
	if err == nil {
		return key, path, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, path, false, fmt.Errorf("load key %s: %w", path, err)
	}

	// First use: generate and persist a fresh key.
	key, err = receipt.GenerateKey()
	if err != nil {
		return nil, path, false, err
	}
	if err := saveKey(path, key); err != nil {
		return nil, path, false, err
	}
	return key, path, true, nil
}
