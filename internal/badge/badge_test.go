package badge

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"

	"github.com/agenticraptor/localproof/internal/receipt"
)

// assertWellFormed fails if s is not well-formed XML.
func assertWellFormed(t *testing.T, s string) {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(s))
	for {
		_, err := dec.Token()
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatalf("not well-formed XML: %v", err)
		}
	}
}

func TestFromReceiptAirtightClean(t *testing.T) {
	r := &receipt.Receipt{Body: receipt.Body{
		Enforcement: receipt.EnforcementNetns,
		Summary:     receipt.Summary{Blocked: 3},
	}}
	b := FromReceipt(r, true)
	if b.Message != "no data sent" {
		t.Errorf("message = %q, want %q", b.Message, "no data sent")
	}
	if b.Color != "brightgreen" {
		t.Errorf("color = %q, want brightgreen", b.Color)
	}
}

func TestFromReceiptCooperativeCleanIsSofter(t *testing.T) {
	// No egress, but only the cooperative proxy — must NOT claim "no data sent".
	r := &receipt.Receipt{Body: receipt.Body{
		Enforcement: receipt.EnforcementProxy,
		Summary:     receipt.Summary{Blocked: 1},
	}}
	b := FromReceipt(r, true)
	if b.Message == "no data sent" {
		t.Error("cooperative proxy run must not claim 'no data sent'")
	}
	if b.Color == "brightgreen" {
		t.Errorf("cooperative run should not be brightgreen, got %q", b.Color)
	}
}

func TestFromReceiptUnverifiedIsGrey(t *testing.T) {
	r := &receipt.Receipt{Body: receipt.Body{
		Enforcement: receipt.EnforcementNetns,
		Summary:     receipt.Summary{},
	}}
	b := FromReceipt(r, false)
	if b.Message != "unverified" || b.Color != "lightgrey" {
		t.Errorf("unverified receipt should be a grey 'unverified' badge, got %q/%q", b.Message, b.Color)
	}
}

func TestFromReceiptWithEgress(t *testing.T) {
	r := &receipt.Receipt{Body: receipt.Body{Summary: receipt.Summary{
		Allowed: 2, BytesOut: 2048, DistinctHosts: []string{"a.com", "b.com"},
	}}}
	b := FromReceipt(r, true)
	if b.Color != "orange" {
		t.Errorf("color = %q, want orange", b.Color)
	}
	if !strings.Contains(b.Message, "2 hosts") {
		t.Errorf("message = %q, want it to mention 2 hosts", b.Message)
	}
}

func TestSVGIsWellFormed(t *testing.T) {
	b := Badge{Label: "localproof", Message: "no data sent", Color: "brightgreen"}
	svg := b.SVG()
	assertWellFormed(t, svg)
	if !strings.Contains(svg, "no data sent") || !strings.Contains(svg, "localproof") {
		t.Error("SVG should contain the label and message text")
	}
	if !strings.Contains(svg, "#4c1") {
		t.Error("SVG should contain the resolved brightgreen color")
	}
}

func TestSVGEscaping(t *testing.T) {
	b := Badge{Label: "a&b", Message: "<x>", Color: "blue"}
	svg := b.SVG()
	if strings.Contains(svg, "<x>") || strings.Contains(svg, "a&b") {
		t.Error("special characters must be XML-escaped")
	}
	assertWellFormed(t, svg)
}

func TestColorResolution(t *testing.T) {
	cases := map[string]string{
		"blue":    "#007ec6",
		"#abcdef": "#abcdef",
		"":        "#9f9f9f",
		"bogus":   "#9f9f9f",
	}
	for in, want := range cases {
		if got := (Badge{Color: in}).resolveColor(); got != want {
			t.Errorf("resolveColor(%q) = %q, want %q", in, got, want)
		}
	}
}
