package receipt

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

func signedSample(t *testing.T) (*Receipt, ed25519.PublicKey) {
	t.Helper()
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	r := &Receipt{Body: Body{
		Schema: Schema, Tool: "localproof", Version: "1.0.0",
		Command: []string{"curl", "https://example.com"},
		Mode:    ModeBlock, Enforcement: EnforcementProxy,
		Events: sampleEvents(), Summary: BuildSummary(sampleEvents()),
	}}
	if err := Sign(r, key); err != nil {
		t.Fatal(err)
	}
	return r, key.Public().(ed25519.PublicKey)
}

func TestSignVerifyRoundTrip(t *testing.T) {
	r, pub := signedSample(t)
	if !r.Signed() {
		t.Fatal("receipt should be signed")
	}
	res, err := Verify(r, nil)
	if err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if res.Fingerprint == "" {
		t.Error("expected a fingerprint")
	}
	// Pinning the correct key must also pass.
	if _, err := Verify(r, pub); err != nil {
		t.Errorf("verify with pinned key failed: %v", err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	r, _ := signedSample(t)
	r.Body.Command = []string{"curl", "https://evil.example.com"} // tamper after signing
	_, err := Verify(r, nil)
	if !errors.Is(err, ErrHashMismatch) {
		t.Errorf("expected ErrHashMismatch, got %v", err)
	}
}

func TestVerifyDetectsForgedSignature(t *testing.T) {
	r, _ := signedSample(t)
	// Change the body and update the stored hash to match, so integrity passes
	// but the signature (over the original body) must fail.
	r.Body.ExitCode = 99
	h, _ := HashHex(r.Body)
	r.Signature.Hash = h
	_, err := Verify(r, nil)
	if !errors.Is(err, ErrBadSignature) {
		t.Errorf("expected ErrBadSignature, got %v", err)
	}
}

func TestVerifyKeyMismatch(t *testing.T) {
	r, _ := signedSample(t)
	other, _ := GenerateKey()
	_, err := Verify(r, other.Public().(ed25519.PublicKey))
	if !errors.Is(err, ErrKeyMismatch) {
		t.Errorf("expected ErrKeyMismatch, got %v", err)
	}
}

func TestVerifyUnsigned(t *testing.T) {
	r := &Receipt{Body: Body{Schema: Schema, Tool: "localproof"}}
	_, err := Verify(r, nil)
	if !errors.Is(err, ErrNoSignature) {
		t.Errorf("expected ErrNoSignature, got %v", err)
	}
}

func TestKeyEncodingRoundTrip(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	enc := EncodePrivateKey(key)
	back, err := DecodePrivateKey(enc + "\n") // trailing newline must be tolerated
	if err != nil {
		t.Fatal(err)
	}
	if !back.Equal(key) {
		t.Error("private key did not round-trip")
	}

	pub := key.Public().(ed25519.PublicKey)
	pubEnc := EncodePublicKey(pub)
	decoded, err := DecodePublicKey(pubEnc)
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(decoded) != Fingerprint(pub) {
		t.Error("public key fingerprint mismatch after round-trip")
	}
}
