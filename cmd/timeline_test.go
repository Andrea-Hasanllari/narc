package cmd

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// SCAN-04: each sweep says what changed since the one before, and a run of
// sweeps that changed nothing is one line.
func TestTimelineSweepChanges(t *testing.T) {
	if got := sweepSummary(6, nil); !strings.Contains(got, "first sweep") {
		t.Errorf("oldest sweep: %q", got)
	}
	if got := sweepSummary(6, &SweepChanges{}); got != "6 hosts · no change" {
		t.Errorf("unchanged: %q", got)
	}
	if got := sweepSummary(7, &SweepChanges{New: 1, Gone: 2}); got != "7 hosts · +1 new -2 gone" {
		t.Errorf("changed: %q", got)
	}

	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.Local)
	ev := func(min int, c *SweepChanges) Event {
		return Event{At: at.Add(time.Duration(min) * time.Minute), Kind: "sweep", Subject: "10.0.0.0/24",
			Hosts: 5, Summary: sweepSummary(5, c), Changes: c}
	}
	events := []Event{
		ev(50, &SweepChanges{New: 1}),
		ev(40, &SweepChanges{}), ev(30, &SweepChanges{}), ev(20, &SweepChanges{}),
		ev(10, nil),
	}

	r, w, _ := os.Pipe()
	stdout := os.Stdout
	os.Stdout = w
	printTimeline(events)
	w.Close()
	os.Stdout = stdout
	b, _ := io.ReadAll(r)
	out := string(b)

	if !strings.Contains(out, "3 sweeps, no change · 5 hosts") || !strings.Contains(out, "12:20–12:40") {
		t.Errorf("unchanged run not collapsed:\n%s", out)
	}
	if strings.Count(out, "no change") != 1 {
		t.Errorf("unchanged sweeps still listed one by one:\n%s", out)
	}
	if !strings.Contains(out, "+1 new") || !strings.Contains(out, "first sweep") {
		t.Errorf("changed or first sweep missing:\n%s", out)
	}
}
