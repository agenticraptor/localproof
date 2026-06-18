package receipt

import (
	"strings"
	"testing"
)

func TestSafeStringStripsControlChars(t *testing.T) {
	// An ANSI clear-screen sequence smuggled into a hostname.
	in := "evil.com\x1b[2J\x1b[1;1H pwned\nsecond"
	out := SafeString(in, 253)
	if strings.ContainsRune(out, 0x1b) {
		t.Errorf("escape byte survived sanitization: %q", out)
	}
	if strings.ContainsAny(out, "\n\r\t") {
		t.Errorf("control whitespace survived: %q", out)
	}
	if !strings.HasPrefix(out, "evil.com") {
		t.Errorf("printable content should be preserved, got %q", out)
	}
}

func TestSafeStringPreservesUnicode(t *testing.T) {
	in := "münchen.example.com" // legitimate non-ASCII (IDN-ish)
	if out := SafeString(in, 253); out != in {
		t.Errorf("unicode should be preserved: got %q", out)
	}
}

func TestSafeStringTruncates(t *testing.T) {
	in := strings.Repeat("a", 1000)
	out := SafeString(in, 10)
	// 10 runes + an ellipsis marker.
	if len([]rune(out)) != 11 {
		t.Errorf("expected 10 runes + ellipsis, got %d runes: %q", len([]rune(out)), out)
	}
	if !strings.HasSuffix(out, "…") {
		t.Errorf("expected ellipsis suffix, got %q", out)
	}
}

func TestSafeStringEmptyAndDefault(t *testing.T) {
	if SafeString("", 0) != "" {
		t.Error("empty input should stay empty")
	}
	// max <= 0 falls back to a default bound, not zero-length output.
	if got := SafeString("hello", 0); got != "hello" {
		t.Errorf("default bound should not truncate short input, got %q", got)
	}
}
