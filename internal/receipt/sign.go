package receipt

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// Signing-related errors.
var (
	// ErrNoSignature is returned when verifying a receipt that carries none.
	ErrNoSignature = errors.New("receipt is not signed")
	// ErrBadSignature means the signature did not verify against the body.
	ErrBadSignature = errors.New("signature does not match receipt body")
	// ErrHashMismatch means the stored hash does not match the body bytes.
	ErrHashMismatch = errors.New("receipt body hash mismatch (receipt was modified)")
	// ErrKeyMismatch means the receipt was signed by a different key than the
	// one the caller pinned.
	ErrKeyMismatch = errors.New("receipt was not signed by the expected key")
	// ErrUnsupportedAlgo means the signature algorithm is not recognized.
	ErrUnsupportedAlgo = errors.New("unsupported signature algorithm")
)

// GenerateKey returns a new ed25519 private key from a cryptographically secure
// source.
func GenerateKey() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

// EncodePrivateKey serializes a private key seed as base64 for on-disk storage.
func EncodePrivateKey(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv.Seed())
}

// DecodePrivateKey parses a base64-encoded ed25519 seed back into a key.
func DecodePrivateKey(s string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(trimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid private key length: got %d, want %d", len(seed), ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// EncodePublicKey serializes a public key as base64.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// DecodePublicKey parses a base64-encoded ed25519 public key.
func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(trimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key length: got %d, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// Fingerprint returns a short, human-comparable fingerprint of a public key:
// the first 8 bytes of its sha256, hex-encoded and grouped.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	h := hex.EncodeToString(sum[:8])
	// group as xxxx-xxxx-xxxx-xxxx for readability
	return fmt.Sprintf("%s-%s-%s-%s", h[0:4], h[4:8], h[8:12], h[12:16])
}

// Sign attaches an ed25519 signature over the receipt's canonical body bytes.
// It overwrites any existing signature.
func Sign(r *Receipt, priv ed25519.PrivateKey) error {
	raw, err := CanonicalBytes(r.Body)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	sig := ed25519.Sign(priv, raw)
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return errors.New("private key does not expose an ed25519 public key")
	}
	r.Signature = &Signature{
		Algorithm: "ed25519",
		PublicKey: EncodePublicKey(pub),
		Hash:      hex.EncodeToString(sum[:]),
		Value:     base64.StdEncoding.EncodeToString(sig),
	}
	return nil
}

// VerifyResult reports the outcome of verifying a receipt.
type VerifyResult struct {
	PublicKey   ed25519.PublicKey
	Fingerprint string
}

// Verify checks a receipt's integrity and signature. If expected is non-nil,
// the receipt must have been signed by that exact public key. On success it
// returns details about the signing key.
func Verify(r *Receipt, expected ed25519.PublicKey) (*VerifyResult, error) {
	if r.Signature == nil {
		return nil, ErrNoSignature
	}
	if r.Signature.Algorithm != "ed25519" {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgo, r.Signature.Algorithm)
	}

	pub, err := DecodePublicKey(r.Signature.PublicKey)
	if err != nil {
		return nil, err
	}
	if expected != nil && !pub.Equal(expected) {
		return nil, ErrKeyMismatch
	}

	raw, err := CanonicalBytes(r.Body)
	if err != nil {
		return nil, err
	}

	// Integrity: the stored hash must match the recomputed body bytes.
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != r.Signature.Hash {
		return nil, ErrHashMismatch
	}

	sig, err := base64.StdEncoding.DecodeString(r.Signature.Value)
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(pub, raw, sig) {
		return nil, ErrBadSignature
	}

	return &VerifyResult{
		PublicKey:   pub,
		Fingerprint: Fingerprint(pub),
	}, nil
}

// trimSpace removes surrounding whitespace/newlines that commonly sneak in when
// keys are read from files or pasted on the command line.
func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && isSpace(s[start]) {
		start++
	}
	for end > start && isSpace(s[end-1]) {
		end--
	}
	return s[start:end]
}

func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}
