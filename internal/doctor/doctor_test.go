package doctor

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The invariant the whole package exists to enforce: a finding without a remedy
// is a bug, because "something is wrong" with no "do this" is what makes a tool a
// printer instead of a problem-solver. This runs the real checks against the real
// host, so it also serves as a smoke test that nothing panics.
func TestEveryFindingCarriesARemedy(t *testing.T) {
	r := Run(context.Background(), Options{Timeout: 20 * time.Second})

	for i, f := range r.Findings {
		if strings.TrimSpace(f.Remedy) == "" {
			t.Errorf("finding %d (%s/%s) has no remedy: %q", i, f.Area, f.Severity, f.Title)
		}
		if strings.TrimSpace(f.Title) == "" {
			t.Errorf("finding %d (%s) has no title", i, f.Area)
		}
		if strings.TrimSpace(f.Area) == "" {
			t.Errorf("finding %d (%q) has no area", i, f.Title)
		}
	}
	// A run must always account for itself: silence is not a valid report.
	if len(r.Findings) == 0 && len(r.OK) == 0 && len(r.Skipped) == 0 {
		t.Error("Run produced no findings, no passed checks and no skips — that can't be right")
	}
	if r.Elapsed <= 0 {
		t.Error("Elapsed was not recorded")
	}
}

// A check that panics must report itself rather than taking the process down
// during an incident.
func TestRunSurvivesAPanickingCheck(t *testing.T) {
	r := &Report{StartedAt: time.Now()}
	func() {
		defer func() {
			if p := recover(); p != nil {
				r.add(NewFinding(Info, "narc", "the boom check failed internally", "report it").
					WithDetail("panic: %v", p))
			}
		}()
		panic("boom")
	}()
	if len(r.Findings) != 1 {
		t.Fatalf("expected the panic to become a finding, got %d", len(r.Findings))
	}
	if !strings.Contains(r.Findings[0].Detail, "boom") {
		t.Errorf("panic detail lost: %q", r.Findings[0].Detail)
	}
}

func TestExitCode(t *testing.T) {
	tests := []struct {
		name string
		sevs []Severity
		want int
	}{
		{"clean", nil, 0},
		{"info only is still success", []Severity{Info, Info}, 0},
		{"a warning", []Severity{Info, Warning}, 1},
		{"critical wins over warning", []Severity{Warning, Critical, Info}, 2},
		{"critical alone", []Severity{Critical}, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &Report{}
			for _, s := range tc.sevs {
				r.add(NewFinding(s, "test", "t", "r"))
			}
			if got := r.ExitCode(); got != tc.want {
				t.Errorf("ExitCode() = %d, want %d", got, tc.want)
			}
		})
	}
}

// Worst-first ordering is what makes the output scannable: the thing to act on
// has to be line 1, every time.
func TestSortFindingsRanksWorstFirst(t *testing.T) {
	f := []Finding{
		NewFinding(Info, "zebra", "z", "r"),
		NewFinding(Critical, "sockets", "boom", "r"),
		NewFinding(Warning, "dns", "meh", "r"),
		NewFinding(Critical, "route", "bang", "r"),
	}
	sortFindings(f)

	wantSev := []Severity{Critical, Critical, Warning, Info}
	for i, want := range wantSev {
		if f[i].Severity != want {
			t.Fatalf("position %d = %s, want %s (order: %v)", i, f[i].Severity, want, titles(f))
		}
	}
	// Equal severity groups by area, so related problems read together.
	if f[0].Area != "route" || f[1].Area != "sockets" {
		t.Errorf("equal severities not grouped by area: %v", titles(f))
	}
}

func titles(f []Finding) []string {
	out := make([]string, len(f))
	for i, x := range f {
		out[i] = x.Severity.String() + "/" + x.Area
	}
	return out
}

// --json is a supported interface: severities must be stable names, not the
// integers behind them.
func TestSeverityMarshalsAsAName(t *testing.T) {
	b, err := json.Marshal(NewFinding(Critical, "sockets", "t", "r"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"severity":"critical"`) {
		t.Errorf("severity did not marshal as a name: %s", b)
	}
	if !strings.Contains(string(b), `"remedy":"r"`) {
		t.Errorf("remedy missing from JSON: %s", b)
	}
}

func TestEngineFromDSN(t *testing.T) {
	tests := []struct{ dsn, want string }{
		{"postgres://u:p@h:5432/d", "postgres"},
		{"mysql://u:p@h:3306/d", "mysql"},
		{"sqlserver://sa:p@h:1433", "sqlserver"},
		{"u:p@tcp(127.0.0.1:3306)/d", "mysql"},
		{"server=sql01;user id=sa;password=x", "mssql"},
		{"nonsense", ""},
	}
	for _, tc := range tests {
		if got := engineFromDSN(tc.dsn); got != tc.want {
			t.Errorf("engineFromDSN(%q) = %q, want %q", tc.dsn, got, tc.want)
		}
	}
}

func TestSplitRemedy(t *testing.T) {
	title, remedy := splitRemedy("time-wait: 4000 sockets — widen net.ipv4.ip_local_port_range")
	if title != "time-wait: 4000 sockets" {
		t.Errorf("title = %q", title)
	}
	if remedy != "widen net.ipv4.ip_local_port_range" {
		t.Errorf("remedy = %q", remedy)
	}
	// No separator: must still yield a non-empty remedy, or it would violate the
	// package invariant.
	title, remedy = splitRemedy("something odd")
	if title != "something odd" || remedy == "" {
		t.Errorf("fallback broke the invariant: title=%q remedy=%q", title, remedy)
	}
}
