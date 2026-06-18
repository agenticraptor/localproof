package receipt

import (
	"bytes"
	"testing"
	"time"
)

func sampleEvents() []Event {
	return []Event{
		{Protocol: "https", Host: "b.example.com", Port: 443, Action: ActionBlocked},
		{Protocol: "https", Host: "a.example.com", Port: 443, Action: ActionAllowed, BytesOut: 100, BytesIn: 200},
		{Protocol: "http", Host: "b.example.com", Port: 80, Action: ActionFailed},
	}
}

func TestBuildSummary(t *testing.T) {
	s := BuildSummary(sampleEvents())
	if s.Attempts != 3 {
		t.Errorf("attempts = %d, want 3", s.Attempts)
	}
	if s.Blocked != 1 || s.Allowed != 1 || s.Failed != 1 {
		t.Errorf("counts blocked/allowed/failed = %d/%d/%d, want 1/1/1", s.Blocked, s.Allowed, s.Failed)
	}
	if s.BytesOut != 100 || s.BytesIn != 200 {
		t.Errorf("bytes out/in = %d/%d, want 100/200", s.BytesOut, s.BytesIn)
	}
	// Distinct hosts must be de-duplicated and sorted.
	want := []string{"a.example.com", "b.example.com"}
	if len(s.DistinctHosts) != len(want) {
		t.Fatalf("distinct hosts = %v, want %v", s.DistinctHosts, want)
	}
	for i := range want {
		if s.DistinctHosts[i] != want[i] {
			t.Errorf("distinct hosts = %v, want %v", s.DistinctHosts, want)
		}
	}
}

func TestCanonicalBytesDeterministic(t *testing.T) {
	body := Body{
		Schema: Schema, Tool: "localproof", Version: "1.0.0",
		Command: []string{"curl", "x"}, Mode: ModeBlock, Enforcement: EnforcementProxy,
		StartedAt: time.Unix(1, 0).UTC(), FinishedAt: time.Unix(2, 0).UTC(),
		Events:  sampleEvents(),
		Summary: BuildSummary(sampleEvents()),
	}
	a, err := CanonicalBytes(body)
	if err != nil {
		t.Fatal(err)
	}
	b, err := CanonicalBytes(body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Error("canonical bytes are not deterministic across calls")
	}
}

func TestCleanExit(t *testing.T) {
	clean := &Receipt{Body: Body{ExitCode: 0, Summary: Summary{Allowed: 0, BytesOut: 0}}}
	if !clean.CleanExit() {
		t.Error("expected clean receipt to report CleanExit")
	}
	dirty := &Receipt{Body: Body{ExitCode: 0, Summary: Summary{Allowed: 1, BytesOut: 10}}}
	if dirty.CleanExit() {
		t.Error("receipt with egress should not be clean")
	}
	failed := &Receipt{Body: Body{ExitCode: 1, Summary: Summary{}}}
	if failed.CleanExit() {
		t.Error("receipt with non-zero exit should not be clean")
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	r := &Receipt{Body: Body{Schema: Schema, Tool: "localproof", Command: []string{"echo"}, Events: sampleEvents(), Summary: BuildSummary(sampleEvents())}}
	data, err := Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Body.Tool != "localproof" || len(got.Body.Events) != 3 {
		t.Errorf("round trip lost data: %+v", got.Body)
	}
}
