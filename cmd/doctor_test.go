package cmd

import (
	"strings"
	"testing"
)

// The summary line must break between items, never inside one: a terminal's hard
// wrap splits mid-word ("certificate(s) / valid for 30+ days"), which reads as
// broken output rather than as a laid-out report.
func TestWrapJoin(t *testing.T) {
	items := []string{
		"narc has every capability it needs",
		"1 DNS resolver answering",
		"gateway 192.168.1.254 reachable, 2.5ms",
		"2 local TLS certificates valid for 30+ days",
	}

	lines := wrapJoin(items, " · ", 96)
	if len(lines) < 2 {
		t.Fatalf("expected the long summary to wrap, got %d line(s)", len(lines))
	}
	for i, l := range lines {
		if len(l) > 96 {
			t.Errorf("line %d is %d chars, over the 96 limit: %q", i, len(l), l)
		}
	}
	// Every item must survive intact — wrapping must not truncate or split one.
	joined := strings.Join(lines, " · ")
	for _, it := range items {
		if !strings.Contains(joined, it) {
			t.Errorf("item lost or split by wrapping: %q", it)
		}
	}
}

func TestWrapJoinEdgeCases(t *testing.T) {
	if got := wrapJoin(nil, " · ", 40); len(got) != 0 {
		t.Errorf("wrapJoin(nil) = %v, want empty", got)
	}
	if got := wrapJoin([]string{"one"}, " · ", 40); len(got) != 1 || got[0] != "one" {
		t.Errorf("single item = %v", got)
	}
	// An item longer than the width can't be broken, and must not be dropped.
	long := strings.Repeat("x", 50)
	got := wrapJoin([]string{"a", long}, " · ", 20)
	if len(got) != 2 || got[1] != long {
		t.Errorf("oversized item mishandled: %v", got)
	}
}
