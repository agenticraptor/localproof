// Package receipt defines localproof's privacy receipt: a structured, hashable,
// signable record of every network connection a wrapped program attempted and
// whether any bytes were allowed to leave the machine.
//
// The receipt is split into a Body (the facts being attested) and an optional
// Signature over the canonical encoding of that Body. Verification recomputes
// the canonical bytes from the Body and checks them against the signature, so a
// receipt cannot be edited after the fact without invalidating it.
package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"
)

// Schema is the receipt schema identifier, embedded in every Body so future
// versions remain self-describing.
const Schema = "localproof/receipt@1"

// Action is what localproof did with a connection attempt.
type Action string

// The possible actions recorded for a connection attempt.
const (
	// ActionBlocked means the attempt was intercepted and no bytes were
	// forwarded to the destination.
	ActionBlocked Action = "blocked"
	// ActionAllowed means the attempt was forwarded (observe mode or an
	// allowlisted host) and bytes were proxied to the destination.
	ActionAllowed Action = "allowed"
	// ActionFailed means localproof attempted to forward the connection but the
	// dial itself failed (e.g. no route, DNS failure).
	ActionFailed Action = "failed"
)

// Mode is the egress policy localproof enforced for the run.
type Mode string

// The egress policies.
const (
	// ModeBlock denies all egress (except explicitly allowlisted hosts) and
	// records every attempt. This is the default and the basis of the
	// "nothing was sent" claim.
	ModeBlock Mode = "block"
	// ModeObserve forwards traffic and records what was sent. Use it to learn
	// what a tool talks to rather than to prove it stays local.
	ModeObserve Mode = "observe"
)

// Enforcement is the mechanism used to intercept traffic.
const (
	// EnforcementProxy routes the program's traffic through localproof's
	// in-process proxy via proxy environment variables. Cross-platform, but
	// cooperative: a program using raw sockets could bypass it.
	EnforcementProxy = "proxy-env"
	// EnforcementNetns additionally runs the program inside a Linux network
	// namespace with no external route, so even non-cooperating programs
	// physically cannot reach the network. Airtight on Linux.
	EnforcementNetns = "linux-netns"
)

// Event is a single connection attempt observed during the run.
type Event struct {
	Seq      int    `json:"seq"`              // 1-based order of observation
	OffsetMS int64  `json:"offset_ms"`        // milliseconds since the run started
	Protocol string `json:"protocol"`         // http, https, socks5, ...
	Host     string `json:"host"`             // destination host as requested by the program
	Port     int    `json:"port"`             // destination port
	Action   Action `json:"action"`           // blocked | allowed | failed
	BytesOut int64  `json:"bytes_out"`        // bytes proxied toward the destination
	BytesIn  int64  `json:"bytes_in"`         // bytes proxied back from the destination
	Detail   string `json:"detail,omitempty"` // request line or block reason
}

// Summary aggregates the events for quick scanning and badge generation.
type Summary struct {
	Attempts      int      `json:"attempts"`
	Blocked       int      `json:"blocked"`
	Allowed       int      `json:"allowed"`
	Failed        int      `json:"failed"`
	BytesOut      int64    `json:"bytes_out"`
	BytesIn       int64    `json:"bytes_in"`
	DistinctHosts []string `json:"distinct_hosts"`
}

// Body holds the facts a receipt attests to. Its JSON encoding is canonical and
// is what gets hashed and signed; keep field order stable across versions.
type Body struct {
	Schema      string    `json:"schema"`
	Tool        string    `json:"tool"`
	Version     string    `json:"version"`
	Platform    string    `json:"platform"` // GOOS/GOARCH
	Command     []string  `json:"command"`
	Mode        Mode      `json:"mode"`
	Enforcement string    `json:"enforcement"`
	Allowlist   []string  `json:"allowlist,omitempty"`
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`
	DurationMS  int64     `json:"duration_ms"`
	ExitCode    int       `json:"exit_code"`
	Events      []Event   `json:"events"`
	Summary     Summary   `json:"summary"`
}

// Signature is an optional detached signature over a Body's canonical bytes.
// It deliberately contains only fields derived from the signed body; there is no
// separate "signed at" field, because anything outside the signed body would be
// freely mutable. Use Body.FinishedAt (which is signed) for run timing.
type Signature struct {
	Algorithm string `json:"algorithm"`  // "ed25519"
	PublicKey string `json:"public_key"` // base64 (standard encoding)
	Hash      string `json:"hash"`       // sha256 hex of the canonical body
	Value     string `json:"signature"`  // base64 signature over the canonical body
}

// Receipt is the top-level document written to disk.
type Receipt struct {
	Body      Body       `json:"body"`
	Signature *Signature `json:"signature,omitempty"`
}

// Signed reports whether the receipt carries a signature.
func (r *Receipt) Signed() bool { return r.Signature != nil }

// CanonicalBytes returns the deterministic JSON encoding of b used for hashing
// and signing. Go encodes struct fields in declaration order and escapes
// consistently, so the output is stable for a given Body.
func CanonicalBytes(b Body) ([]byte, error) {
	return json.Marshal(b)
}

// HashHex returns the hex-encoded sha256 of b's canonical bytes.
func HashHex(b Body) (string, error) {
	raw, err := CanonicalBytes(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// BuildSummary computes a Summary from a slice of events. The distinct host
// list is sorted so the canonical encoding is reproducible.
func BuildSummary(events []Event) Summary {
	s := Summary{Attempts: len(events)}
	hostSet := make(map[string]struct{})
	for _, e := range events {
		switch e.Action {
		case ActionBlocked:
			s.Blocked++
		case ActionAllowed:
			s.Allowed++
		case ActionFailed:
			s.Failed++
		}
		s.BytesOut += e.BytesOut
		s.BytesIn += e.BytesIn
		if e.Host != "" {
			hostSet[e.Host] = struct{}{}
		}
	}
	s.DistinctHosts = make([]string, 0, len(hostSet))
	for h := range hostSet {
		s.DistinctHosts = append(s.DistinctHosts, h)
	}
	sort.Strings(s.DistinctHosts)
	return s
}

// Marshal returns the pretty-printed JSON for writing a receipt to disk.
func Marshal(r *Receipt) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// Unmarshal parses a receipt document.
func Unmarshal(data []byte) (*Receipt, error) {
	var r Receipt
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// CleanExit reports whether the wrapped program exited successfully AND no bytes
// were allowed to leave the machine. It is the one-line "is this tool local?"
// answer used by the badge and verify command.
func (r *Receipt) CleanExit() bool {
	return r.Body.ExitCode == 0 && r.Body.Summary.Allowed == 0 && r.Body.Summary.BytesOut == 0
}
