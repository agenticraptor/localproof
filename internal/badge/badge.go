// Package badge renders a small, self-contained SVG status badge from a privacy
// receipt — the shareable artifact authors drop into a README to advertise a
// verifiable "no data sent" claim. It makes no network calls and embeds no
// external assets.
package badge

import (
	"fmt"
	"strings"

	"github.com/agenticraptor/localproof/internal/receipt"
)

// Badge is a two-section label/message badge.
type Badge struct {
	Label   string
	Message string
	Color   string // a named color (see colors) or a #hex value
}

// namedColors maps shields-style color names to hex values.
var namedColors = map[string]string{
	"brightgreen": "#4c1",
	"green":       "#97ca00",
	"yellowgreen": "#a4a61d",
	"yellow":      "#dfb317",
	"orange":      "#fe7d37",
	"red":         "#e05d44",
	"blue":        "#007ec6",
	"lightgrey":   "#9f9f9f",
	"grey":        "#9f9f9f",
	"gray":        "#9f9f9f",
}

// FromReceipt derives the default badge content from a receipt. verified must
// report whether the receipt's signature was checked and valid — an unverified
// or tampered receipt yields a grey "unverified" badge rather than a green
// claim, so a hand-authored JSON cannot mint a trustworthy-looking badge.
//
// The badge distinguishes the two guarantees honestly: a bright-green "no data
// sent" is reserved for airtight network-namespace runs; a cooperative proxy run
// with no observed egress gets a softer green "no egress observed".
func FromReceipt(r *receipt.Receipt, verified bool) Badge {
	b := Badge{Label: "localproof"}
	if !verified {
		b.Message = "unverified"
		b.Color = "lightgrey"
		return b
	}

	s := r.Body.Summary
	noEgress := s.Allowed == 0 && s.BytesOut == 0
	switch {
	case noEgress && r.Body.Enforcement == receipt.EnforcementNetns:
		b.Message = "no data sent"
		b.Color = "brightgreen"
	case noEgress:
		b.Message = "no egress observed"
		b.Color = "green"
	default:
		if hosts := len(s.DistinctHosts); hosts > 0 {
			b.Message = fmt.Sprintf("%s to %s", humanBytes(s.BytesOut), plural(hosts, "host"))
		} else {
			b.Message = fmt.Sprintf("%s sent", humanBytes(s.BytesOut))
		}
		b.Color = "orange"
	}
	return b
}

// resolveColor returns a hex color for a named or hex color, defaulting to grey.
func (b Badge) resolveColor() string {
	c := strings.TrimSpace(b.Color)
	if c == "" {
		return namedColors["lightgrey"]
	}
	if strings.HasPrefix(c, "#") {
		return c
	}
	if hex, ok := namedColors[strings.ToLower(c)]; ok {
		return hex
	}
	return namedColors["lightgrey"]
}

// SVG renders the badge as a flat-style SVG document.
func (b Badge) SVG() string {
	label := b.Label
	if label == "" {
		label = "localproof"
	}
	message := b.Message
	color := b.resolveColor()

	lw := textWidth(label) + 10
	mw := textWidth(message) + 10
	w := lw + mw

	// Scaled (x10) coordinates, the convention shields.io uses for crisp text.
	lx := lw * 10 / 2
	mx := (lw + mw/2) * 10
	lLen := (lw - 10) * 10
	mLen := (mw - 10) * 10

	el, em := escapeXML(label), escapeXML(message)

	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s: %s">`, w, el, em)
	fmt.Fprintf(&sb, `<title>%s: %s</title>`, el, em)
	fmt.Fprint(&sb, `<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>`)
	fmt.Fprintf(&sb, `<clipPath id="r"><rect width="%d" height="20" rx="3" fill="#fff"/></clipPath>`, w)
	fmt.Fprint(&sb, `<g clip-path="url(#r)">`)
	fmt.Fprintf(&sb, `<rect width="%d" height="20" fill="#555"/>`, lw)
	fmt.Fprintf(&sb, `<rect x="%d" width="%d" height="20" fill="%s"/>`, lw, mw, color)
	fmt.Fprintf(&sb, `<rect width="%d" height="20" fill="url(#s)"/>`, w)
	fmt.Fprint(&sb, `</g>`)
	fmt.Fprint(&sb, `<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="110" text-rendering="geometricPrecision">`)
	fmt.Fprintf(&sb, `<text aria-hidden="true" x="%d" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="%d">%s</text>`, lx, lLen, el)
	fmt.Fprintf(&sb, `<text x="%d" y="140" transform="scale(.1)" textLength="%d">%s</text>`, lx, lLen, el)
	fmt.Fprintf(&sb, `<text aria-hidden="true" x="%d" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="%d">%s</text>`, mx, mLen, em)
	fmt.Fprintf(&sb, `<text x="%d" y="140" transform="scale(.1)" textLength="%d">%s</text>`, mx, mLen, em)
	fmt.Fprint(&sb, `</g></svg>`)
	fmt.Fprint(&sb, "\n")
	return sb.String()
}

// textWidth estimates the rendered width (px) of s at the badge font size.
func textWidth(s string) int {
	// Average glyph advance for Verdana 11px is ~7px; narrow glyphs less.
	w := 0
	for _, r := range s {
		switch {
		case r == 'i' || r == 'l' || r == 'I' || r == '.' || r == ',' || r == '\'' || r == ':' || r == '|':
			w += 3
		case r == ' ' || r == 'f' || r == 't' || r == 'j' || r == 'r':
			w += 4
		case r >= 'A' && r <= 'Z' || r == 'm' || r == 'w' || r == 'M' || r == 'W':
			w += 8
		default:
			w += 7
		}
	}
	return w
}

func escapeXML(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}
