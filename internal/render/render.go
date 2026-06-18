// Package render formats a privacy receipt for the terminal: a live line per
// connection attempt while a program runs, and a final verdict summary. It also
// emits the stable JSON document written to disk.
package render

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/agenticraptor/localproof/internal/receipt"
)

// Palette that reads well on light and dark terminals.
var (
	colDim   = lipgloss.AdaptiveColor{Light: "246", Dark: "245"}
	colOK    = lipgloss.Color("42")  // green
	colWarn  = lipgloss.Color("214") // orange
	colErr   = lipgloss.Color("203") // red
	colBlue  = lipgloss.Color("39")  // blue
	colTitle = lipgloss.Color("212") // pink
)

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("231")).Background(colTitle).Padding(0, 1)
	dimStyle   = lipgloss.NewStyle().Foreground(colDim)
	okStyle    = lipgloss.NewStyle().Foreground(colOK).Bold(true)
	warnStyle  = lipgloss.NewStyle().Foreground(colWarn).Bold(true)
	errStyle   = lipgloss.NewStyle().Foreground(colErr).Bold(true)
	blueStyle  = lipgloss.NewStyle().Foreground(colBlue).Bold(true)
	boxOK      = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colOK).Padding(0, 2)
	boxWarn    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colWarn).Padding(0, 2)
)

// Header prints the run banner.
func Header(w io.Writer, command []string, mode receipt.Mode, enforcement string, color bool) {
	title := "🔒 localproof"
	if color {
		title = titleStyle.Render(title)
	}
	policy := string(mode)
	switch enforcement {
	case receipt.EnforcementNetns:
		policy += " · network namespace (airtight)"
	default:
		policy += " · proxy"
	}
	fmt.Fprintf(w, "%s  %s\n", title, dim(color, policy))
	fmt.Fprintf(w, "%s %s\n\n", dim(color, "running:"), strings.Join(command, " "))
}

// Line prints one connection attempt as it happens.
func Line(w io.Writer, e receipt.Event, color bool) {
	var action string
	switch e.Action {
	case receipt.ActionBlocked:
		action = style(color, errStyle, "● blocked")
	case receipt.ActionAllowed:
		action = style(color, warnStyle, "● allowed")
	case receipt.ActionFailed:
		action = style(color, dimStyle, "● failed ")
	default:
		action = string(e.Action)
	}

	dest := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	offset := fmt.Sprintf("+%.1fs", float64(e.OffsetMS)/1000)

	line := fmt.Sprintf("  %s  %-7s %-34s %s",
		action, e.Protocol, truncate(dest, 34), dim(color, offset))
	if e.BytesOut > 0 || e.BytesIn > 0 {
		line += dim(color, fmt.Sprintf("  %s↑ %s↓", humanBytes(e.BytesOut), humanBytes(e.BytesIn)))
	}
	fmt.Fprintln(w, line)
}

// Summary prints the verdict and a per-host breakdown.
func Summary(w io.Writer, r *receipt.Receipt, color bool) {
	s := r.Body.Summary
	noEgress := s.Allowed == 0 && s.BytesOut == 0
	airtight := r.Body.Enforcement == receipt.EnforcementNetns

	var verdict, note string
	switch {
	case noEgress && airtight:
		msg := "✓  No data left this machine"
		if s.Blocked > 0 {
			msg += fmt.Sprintf("  (%s blocked)", plural(s.Blocked, "attempt"))
		}
		verdict = box(color, boxOK, okStyle, msg)
	case noEgress:
		// Cooperative proxy: be honest that this is observation, not enforcement.
		msg := "✓  No egress observed"
		if s.Blocked > 0 {
			msg += fmt.Sprintf("  (%s blocked)", plural(s.Blocked, "attempt"))
		}
		verdict = box(color, boxOK, okStyle, msg)
		note = "cooperative proxy: a program using raw sockets could bypass capture.\n" +
			"for an enforced guarantee, re-run with --isolate (Linux)."
	default:
		msg := fmt.Sprintf("▲  %s sent to %s", humanBytes(s.BytesOut), plural(len(s.DistinctHosts), "host"))
		verdict = box(color, boxWarn, warnStyle, msg)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, verdict)
	if note != "" {
		fmt.Fprintln(w, dim(color, note))
	}

	if len(s.DistinctHosts) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, dim(color, "hosts contacted:"))
		for _, h := range s.DistinctHosts {
			fmt.Fprintf(w, "  %s %s\n", bullet(color), receipt.SafeString(h, 253))
		}
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s attempts=%d blocked=%d allowed=%d failed=%d  out=%s in=%s  exit=%d\n",
		dim(color, "totals:"),
		s.Attempts, s.Blocked, s.Allowed, s.Failed,
		humanBytes(s.BytesOut), humanBytes(s.BytesIn), r.Body.ExitCode)

	if r.Signed() {
		fp := ""
		if pub, err := receipt.DecodePublicKey(r.Signature.PublicKey); err == nil {
			fp = receipt.Fingerprint(pub)
		}
		fmt.Fprintf(w, "%s ed25519 · key %s\n", dim(color, "signed:"), fp)
	} else {
		fmt.Fprintln(w, dim(color, "signed: no (run with --sign to attach a signature)"))
	}
}

// JSON writes the receipt as the stable, pretty-printed document.
func JSON(w io.Writer, r *receipt.Receipt) error {
	data, err := receipt.Marshal(r)
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}

// ---- styling helpers ----

func style(color bool, s lipgloss.Style, text string) string {
	if !color {
		return text
	}
	return s.Render(text)
}

func dim(color bool, text string) string { return style(color, dimStyle, text) }

func box(color bool, b, inner lipgloss.Style, text string) string {
	if !color {
		return text
	}
	return b.Render(inner.Render(text))
}

func bullet(color bool) string {
	if color {
		return blueStyle.Render("→")
	}
	return "→"
}

func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "…"
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}
