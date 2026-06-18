package render

import (
	"bytes"
	"strings"
	"testing"

	"github.com/agenticraptor/localproof/internal/receipt"
)

func TestLinePlain(t *testing.T) {
	var buf bytes.Buffer
	Line(&buf, receipt.Event{
		Protocol: "https", Host: "api.example.com", Port: 443, Action: receipt.ActionBlocked, OffsetMS: 400,
	}, false)
	out := buf.String()
	if !strings.Contains(out, "blocked") || !strings.Contains(out, "api.example.com:443") {
		t.Errorf("line output missing expected tokens: %q", out)
	}
}

func TestSummaryAirtightVerdict(t *testing.T) {
	var buf bytes.Buffer
	r := &receipt.Receipt{Body: receipt.Body{
		ExitCode:    0,
		Enforcement: receipt.EnforcementNetns,
		Summary:     receipt.Summary{Attempts: 2, Blocked: 2},
	}}
	Summary(&buf, r, false)
	out := buf.String()
	if !strings.Contains(out, "No data left this machine") {
		t.Errorf("airtight run should give the strong verdict, got: %q", out)
	}
	if !strings.Contains(out, "signed: no") {
		t.Errorf("expected unsigned note, got: %q", out)
	}
}

func TestSummaryCooperativeVerdictIsHonest(t *testing.T) {
	var buf bytes.Buffer
	r := &receipt.Receipt{Body: receipt.Body{
		ExitCode:    0,
		Enforcement: receipt.EnforcementProxy,
		Summary:     receipt.Summary{Attempts: 2, Blocked: 2},
	}}
	Summary(&buf, r, false)
	out := buf.String()
	if strings.Contains(out, "No data left this machine") {
		t.Errorf("cooperative run must NOT make the strong claim, got: %q", out)
	}
	if !strings.Contains(out, "No egress observed") {
		t.Errorf("expected the softer cooperative verdict, got: %q", out)
	}
	if !strings.Contains(out, "could bypass") {
		t.Errorf("expected the cooperative caveat note, got: %q", out)
	}
}

func TestSummaryEgressVerdict(t *testing.T) {
	var buf bytes.Buffer
	r := &receipt.Receipt{Body: receipt.Body{
		Summary: receipt.Summary{Attempts: 1, Allowed: 1, BytesOut: 1500, DistinctHosts: []string{"example.com"}},
	}}
	Summary(&buf, r, false)
	out := buf.String()
	if !strings.Contains(out, "sent to") || !strings.Contains(out, "example.com") {
		t.Errorf("expected egress verdict listing host, got: %q", out)
	}
}

func TestJSONRoundTrips(t *testing.T) {
	var buf bytes.Buffer
	r := &receipt.Receipt{Body: receipt.Body{Schema: receipt.Schema, Tool: "localproof", Command: []string{"echo", "hi"}}}
	if err := JSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	got, err := receipt.Unmarshal(buf.Bytes())
	if err != nil {
		t.Fatalf("emitted JSON did not parse: %v", err)
	}
	if got.Body.Tool != "localproof" {
		t.Errorf("round trip lost data: %+v", got.Body)
	}
}
