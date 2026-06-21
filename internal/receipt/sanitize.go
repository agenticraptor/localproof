package receipt

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// SafeString strips characters that could subvert a terminal or spoof text from
// an untrusted string, and bounds its length. Hostnames and request details are
// read from the wrapped program — an untrusted source — and are both stored in
// the receipt and printed to the terminal, so they must not be able to smuggle
// ANSI/terminal escape sequences (a "evil\x1b[2J..." or 8-bit "evil\x9b2J..."
// hostname could otherwise rewrite the screen) or bidirectional-override spoofs.
//
// It keeps ordinary printable characters (including non-ASCII/UTF-8 for IDNs),
// drops C0 and C1 control characters, DEL, line/paragraph separators, and bidi
// override/isolate formatting characters, replaces invalid UTF-8, and truncates
// to max runes with an ellipsis.
func SafeString(s string, max int) string {
	if max <= 0 {
		max = 256
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if r == utf8.RuneError {
			r = '?'
		} else if isUnsafeRune(r) {
			continue
		}
		fmt.Fprintf(&b, "%c", r)
		count++
		if count >= max {
			fmt.Fprint(&b, "…")
			break
		}
	}
	return b.String()
}

// isUnsafeRune reports whether r is a control or formatting character that
// should never appear in displayed/stored untrusted text.
func isUnsafeRune(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f: // C0 control characters and DEL
		return true
	case r >= 0x80 && r <= 0x9f: // C1 controls incl. 8-bit CSI (0x9b) / OSC (0x9d)
		return true
	case r == 0x2028, r == 0x2029: // line / paragraph separators
		return true
	case r >= 0x202a && r <= 0x202e: // bidi embeddings / overrides
		return true
	case r >= 0x2066 && r <= 0x2069: // bidi isolates
		return true
	default:
		return false
	}
}
