package snapshot

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// Dir must honour $XDG_DATA_HOME, and must ignore a relative one: the XDG Base
// Directory spec says a relative value is invalid and should be treated as unset.
func TestDirXDG(t *testing.T) {
	tests := []struct {
		name string
		xdg  string
		want string // "" = expect the ~/.local/share fallback
	}{
		{"absolute is used", "/var/lib/narcdata", "/var/lib/narcdata/narc/snapshots"},
		{"relative is ignored", "relative/path", ""},
		{"empty is ignored", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_DATA_HOME", tc.xdg)
			got := Dir()
			if tc.want != "" {
				if got != filepath.FromSlash(tc.want) {
					t.Fatalf("Dir() = %q, want %q", got, tc.want)
				}
				return
			}
			if !strings.HasSuffix(got, filepath.Join(".local", "share", "narc", "snapshots")) &&
				!strings.Contains(got, filepath.Join("narc", "snapshots")) {
				t.Fatalf("Dir() = %q, want the ~/.local/share fallback", got)
			}
			if strings.Contains(got, "relative") {
				t.Fatalf("Dir() = %q used a relative XDG_DATA_HOME", got)
			}
		})
	}
}

func TestPortDiff(t *testing.T) {
	tests := []struct {
		name                   string
		a, b                   []int
		wantAdded, wantRemoved string
	}{
		{"no change", []int{22, 80}, []int{22, 80}, "", ""},
		{"opened", []int{22}, []int{22, 443}, "443", ""},
		{"closed", []int{22, 443}, []int{22}, "", "443"},
		{"both", []int{22, 443}, []int{22, 3306}, "3306", "443"},
		{"from nothing", nil, []int{22}, "22", ""},
		{"to nothing", []int{22}, nil, "", "22"},
		{"unsorted input still sorts", []int{80, 22}, []int{3306, 22, 443}, "443,3306", "80"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			added, removed := portDiff(tc.a, tc.b)
			if got := portsKey(added); got != tc.wantAdded {
				t.Errorf("added = %q, want %q", got, tc.wantAdded)
			}
			if got := portsKey(removed); got != tc.wantRemoved {
				t.Errorf("removed = %q, want %q", got, tc.wantRemoved)
			}
		})
	}
}

// ⑦ Diff used to compare MAC raw, so a host whose ARP entry aged out between
// sweeps ("aa:bb:.." → "") was reported CHANGED. Unknown is not a change — and
// Diff and HostDiff must agree, because they now share one comparison body.
func TestHostChanges(t *testing.T) {
	tests := []struct {
		name         string
		prev, cur    scan.Host
		wantMaterial bool
		wantLine     string // substring the description must contain ("" = no lines)
	}{
		{
			name: "MAC aged out of the ARP cache is not a change",
			prev: scan.Host{IP: "10.0.0.1", MAC: "aa:bb:cc:dd:ee:ff"},
			cur:  scan.Host{IP: "10.0.0.1", MAC: ""},
		},
		{
			name: "MAC newly learned is not a change",
			prev: scan.Host{IP: "10.0.0.1", MAC: ""},
			cur:  scan.Host{IP: "10.0.0.1", MAC: "aa:bb:cc:dd:ee:ff"},
		},
		{
			name:         "a genuinely different MAC is a change",
			prev:         scan.Host{IP: "10.0.0.1", MAC: "aa:bb:cc:dd:ee:ff"},
			cur:          scan.Host{IP: "10.0.0.1", MAC: "11:22:33:44:55:66"},
			wantMaterial: true,
			wantLine:     "MAC changed",
		},
		{
			name: "hostname that failed to resolve this sweep is not a change",
			prev: scan.Host{IP: "10.0.0.1", Hostname: "printer"},
			cur:  scan.Host{IP: "10.0.0.1", Hostname: ""},
		},
		{
			name:         "a genuinely different hostname is a change",
			prev:         scan.Host{IP: "10.0.0.1", Hostname: "printer"},
			cur:          scan.Host{IP: "10.0.0.1", Hostname: "nas"},
			wantMaterial: true,
			wantLine:     "hostname changed",
		},
		{
			name:         "a newly opened port is a change",
			prev:         scan.Host{IP: "10.0.0.1", OpenPorts: []int{22}},
			cur:          scan.Host{IP: "10.0.0.1", OpenPorts: []int{22, 3306}},
			wantMaterial: true,
			wantLine:     "ports opened: 3306",
		},
		{
			// Unlike MAC/hostname, an empty port list is an observation, not a
			// gap: narc probed and found nothing open.
			name:         "all ports closing is a change",
			prev:         scan.Host{IP: "10.0.0.1", OpenPorts: []int{22}},
			cur:          scan.Host{IP: "10.0.0.1"},
			wantMaterial: true,
			wantLine:     "ports closed: 22",
		},
		{
			name:     "ICMP flap is reported but is not material",
			prev:     scan.Host{IP: "10.0.0.1", ICMP: true},
			cur:      scan.Host{IP: "10.0.0.1", ICMP: false},
			wantLine: "ICMP stopped responding",
		},
		{
			name: "identical observations",
			prev: scan.Host{IP: "10.0.0.1", MAC: "aa:bb:cc:dd:ee:ff", OpenPorts: []int{22}},
			cur:  scan.Host{IP: "10.0.0.1", MAC: "aa:bb:cc:dd:ee:ff", OpenPorts: []int{22}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lines, material := hostChanges(tc.prev, tc.cur)
			if material != tc.wantMaterial {
				t.Errorf("material = %v, want %v (lines: %v)", material, tc.wantMaterial, lines)
			}
			if tc.wantLine == "" {
				if len(lines) != 0 {
					t.Errorf("lines = %v, want none", lines)
				}
				return
			}
			if !strings.Contains(strings.Join(lines, "\n"), tc.wantLine) {
				t.Errorf("lines = %v, want one containing %q", lines, tc.wantLine)
			}
		})
	}
}

// The two entry points must not drift apart again: whatever Diff calls CHANGED,
// HostDiff must be able to explain, and vice versa.
func TestDiffAgreesWithHostDiff(t *testing.T) {
	prev := &Snapshot{
		CIDR: "10.0.0.0/24",
		Time: time.Now().Add(-time.Hour),
		Hosts: []scan.Host{
			{IP: "10.0.0.1", Alive: true, MAC: "aa:bb:cc:dd:ee:ff", OpenPorts: []int{22}},
			{IP: "10.0.0.2", Alive: true, MAC: "11:22:33:44:55:66", ICMP: true},
			{IP: "10.0.0.3", Alive: true, OpenPorts: []int{80}},
		},
	}
	cur := []scan.Host{
		{IP: "10.0.0.1", Alive: true, MAC: "", OpenPorts: []int{22}},         // ARP aged out
		{IP: "10.0.0.2", Alive: true, MAC: "11:22:33:44:55:66", ICMP: false}, // ICMP flap
		{IP: "10.0.0.3", Alive: true, OpenPorts: []int{80, 443}},             // real change
		{IP: "10.0.0.9", Alive: true},                                        // new
	}

	got := Diff(prev, cur)
	want := map[string]Change{"10.0.0.3": Changed, "10.0.0.9": New}
	if len(got) != len(want) {
		t.Fatalf("Diff = %v, want %v", got, want)
	}
	for ip, c := range want {
		if got[ip] != c {
			t.Errorf("Diff[%s] = %q, want %q", ip, got[ip], c)
		}
	}

	// The host Diff calls CHANGED must have an explanation; the ones it stayed
	// quiet about must not claim a material change.
	if lines := HostDiff(prev, "10.0.0.3", cur[2]); len(lines) == 0 || strings.HasPrefix(lines[0], "no change") {
		t.Errorf("HostDiff(10.0.0.3) = %v, want an explanation", lines)
	}
	if lines := HostDiff(prev, "10.0.0.1", cur[0]); !strings.HasPrefix(lines[0], "no change") {
		t.Errorf("HostDiff(10.0.0.1) = %v, want \"no change\" — the MAC merely aged out", lines)
	}
}

// writeSnap plants a snapshot file with a chosen age, the way a sweep that many
// hours ago would have left it.
func writeSnap(t *testing.T, cidr string, at time.Time, hosts ...string) string {
	t.Helper()
	dir := Dir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	snap := Snapshot{CIDR: cidr, Time: at}
	for _, ip := range hosts {
		snap.Hosts = append(snap.Hosts, scan.Host{IP: ip, Alive: true})
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, slug(cidr)+"-"+at.Format(stamp)+".json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func names(t *testing.T) []string {
	t.Helper()
	des, err := os.ReadDir(Dir())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, de := range des {
		out = append(out, de.Name())
	}
	sort.Strings(out)
	return out
}

func TestParseName(t *testing.T) {
	tests := []struct {
		base     string
		wantSlug string
		wantOK   bool
	}{
		{"10.0.0.0_24-20260730T101500.json", "10.0.0.0_24", true},
		{"192.168.1.5-20260101T000000.json", "192.168.1.5", true},
		// The stable pointer is not a snapshot and must never be counted or pruned.
		{"10.0.0.0_24-latest.json", "", false},
		{"10.0.0.0_24-notatimestamp.json", "", false},
		{"README", "", false},
		{"-20260730T101500.json", "", false}, // no CIDR part
		{"10.0.0.0_24.json", "", false},      // no timestamp part
	}
	for _, tc := range tests {
		t.Run(tc.base, func(t *testing.T) {
			sl, ts, ok := parseName(tc.base)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if sl != tc.wantSlug {
				t.Errorf("slug = %q, want %q", sl, tc.wantSlug)
			}
			if ts.IsZero() {
				t.Error("timestamp is zero")
			}
		})
	}
}

// ⑪ Snapshots used to accumulate one file per sweep with no bound and no way to
// remove them. Retention must be per-CIDR (sweeping one network shouldn't age
// out another's history) and must never take the "latest" pointer, which is
// what the next sweep diffs against.
func TestPruneKeepsNewestPerCIDR(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	now := time.Now().Truncate(time.Second)

	for i := 0; i < 5; i++ {
		writeSnap(t, "10.0.0.0/24", now.Add(-time.Duration(i)*time.Hour))
	}
	for i := 0; i < 3; i++ {
		writeSnap(t, "192.168.1.0/24", now.Add(-time.Duration(i)*time.Hour))
	}
	if err := os.WriteFile(filepath.Join(Dir(), slug("10.0.0.0/24")+latestSuffix), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	removed, freed, err := Prune("10.0.0.0/24", 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 3 {
		t.Errorf("removed = %d, want 3", removed)
	}
	if freed <= 0 {
		t.Errorf("freed = %d, want the reclaimed bytes", freed)
	}

	got := names(t)
	// 2 kept for 10.0.0.0/24 + its latest pointer + 3 untouched for 192.168.1.0/24
	if len(got) != 6 {
		t.Fatalf("files left = %v, want 6", got)
	}
	var latest, other int
	for _, n := range got {
		if strings.HasSuffix(n, latestSuffix) {
			latest++
		}
		if strings.HasPrefix(n, "192.168.1.0_24") {
			other++
		}
	}
	if latest != 1 {
		t.Errorf("the latest pointer was pruned: %v", got)
	}
	if other != 3 {
		t.Errorf("pruning one CIDR touched another: %v", got)
	}

	// The survivors must be the newest two, not an arbitrary two.
	entries, err := List()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.CIDR == "10.0.0.0/24" && now.Sub(e.Time) > 90*time.Minute {
			t.Errorf("kept a stale snapshot (%s) over a newer one", e.Time)
		}
	}
}

func TestPruneOlderThan(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	now := time.Now().Truncate(time.Second)
	writeSnap(t, "10.0.0.0/24", now)
	writeSnap(t, "10.0.0.0/24", now.Add(-2*time.Hour))
	writeSnap(t, "10.0.0.0/24", now.Add(-48*time.Hour))

	// keep is generous, so only age can remove anything.
	removed, _, err := Prune("", 100, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1 (only the 48h-old sweep)", removed)
	}
	if got := len(names(t)); got != 2 {
		t.Errorf("%d files left, want 2", got)
	}
}

func TestWouldPruneDeletesNothing(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	now := time.Now().Truncate(time.Second)
	for i := 0; i < 4; i++ {
		writeSnap(t, "10.0.0.0/24", now.Add(-time.Duration(i)*time.Hour))
	}

	doomed, err := WouldPrune("", 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(doomed) != 3 {
		t.Errorf("WouldPrune reported %d, want 3", len(doomed))
	}
	if got := len(names(t)); got != 4 {
		t.Errorf("a dry run deleted files: %d left, want 4", got)
	}
}

// Purge is the privacy exit: it must leave nothing behind, pointers included.
func TestPurge(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	now := time.Now().Truncate(time.Second)
	writeSnap(t, "10.0.0.0/24", now)
	writeSnap(t, "192.168.1.0/24", now)
	for _, c := range []string{"10.0.0.0/24", "192.168.1.0/24"} {
		if err := os.WriteFile(filepath.Join(Dir(), slug(c)+latestSuffix), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Scoped to one CIDR: takes that CIDR's pointer, leaves the other alone.
	removed, _, err := Purge("10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2 (snapshot + pointer)", removed)
	}
	if got := names(t); len(got) != 2 {
		t.Fatalf("files left = %v, want the other CIDR's two", got)
	}

	// Unscoped: everything.
	if _, _, err := Purge(""); err != nil {
		t.Fatal(err)
	}
	if got := names(t); len(got) != 0 {
		t.Errorf("purge left %v behind", got)
	}
}

// Save must bound what it writes, and must leave a pointer LoadLatest can find.
func TestSaveIsBoundedAndReadable(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	now := time.Now().Truncate(time.Second)

	// A history from before retention existed: far more than DefaultKeep.
	for i := 1; i <= DefaultKeep+10; i++ {
		writeSnap(t, "10.0.0.0/24", now.Add(-time.Duration(i)*time.Hour))
	}
	if err := Save("10.0.0.0/24", []scan.Host{{IP: "10.0.0.5", Alive: true}}); err != nil {
		t.Fatal(err)
	}

	entries, err := List()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != DefaultKeep {
		t.Errorf("%d snapshots after Save, want DefaultKeep=%d", len(entries), DefaultKeep)
	}
	// List must skip the pointer, so the count above is snapshots only.
	for _, e := range entries {
		if strings.HasSuffix(e.Path, latestSuffix) {
			t.Errorf("List returned the latest pointer: %s", e.Path)
		}
	}
	// Newest first.
	for i := 1; i < len(entries); i++ {
		if entries[i].Time.After(entries[i-1].Time) {
			t.Fatalf("List is not newest-first: %s before %s", entries[i-1].Time, entries[i].Time)
		}
	}

	got, err := LoadLatest("10.0.0.0/24")
	if err != nil || got == nil {
		t.Fatalf("LoadLatest = %v, %v — Save must leave a readable pointer", got, err)
	}
	if len(got.Hosts) != 1 || got.Hosts[0].IP != "10.0.0.5" {
		t.Errorf("LoadLatest returned %+v, want the sweep just saved", got.Hosts)
	}
}

// The timeline turns a pile of files into something addressable. Resolve is
// where a wrong answer would be silent and confusing — picking the wrong sweep
// produces a diff that is entirely plausible and entirely wrong.
func TestResolve(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	now := time.Now().Truncate(time.Second)
	// newest → oldest
	times := []time.Time{now, now.Add(-2 * time.Hour), now.Add(-30 * time.Hour), now.Add(-72 * time.Hour)}
	for _, ts := range times {
		writeSnap(t, "10.0.0.0/24", ts, "10.0.0.1")
	}
	// A second CIDR that must never be selected by these lookups.
	writeSnap(t, "192.168.0.0/24", now.Add(-time.Minute), "192.168.0.1")

	tests := []struct {
		sel     string
		want    time.Time
		wantErr string // substring
	}{
		{sel: "", want: times[0]},
		{sel: "latest", want: times[0]},
		{sel: "now", want: times[0]},
		{sel: "prev", want: times[1]},
		{sel: "previous", want: times[1]},
		{sel: "LATEST", want: times[0]}, // case-insensitive
		{sel: "0", want: times[0]},
		{sel: "2", want: times[2]},
		{sel: "3", want: times[3]},
		// A duration means "as it was this long ago": the newest sweep at least
		// that old, not the nearest one either side.
		{sel: "1h", want: times[1]},
		{sel: "24h", want: times[2]},
		{sel: "48h", want: times[3]},
		{sel: "168h", wantErr: "the oldest is from"},
		// Timestamp prefixes, in either spelling.
		{sel: now.Format("2006-01-02"), want: times[0]},
		{sel: now.Format("20060102T150405"), want: times[0]},
		{sel: now.Format("2006-01-02T15:04:05"), want: times[0]},
		// Failures must show what *is* stored rather than just saying no.
		{sel: "99", wantErr: "index 99 doesn't exist"},
		{sel: "1999-01-01", wantErr: "stored:"},
		{sel: "nonsense", wantErr: "stored:"},
	}
	for _, tc := range tests {
		name := tc.sel
		if name == "" {
			name = "(empty)"
		}
		t.Run(name, func(t *testing.T) {
			got, err := Resolve("10.0.0.0/24", tc.sel)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("Resolve(%q) = %v, want an error", tc.sel, got.Time)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error %q should contain %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Resolve(%q): %v", tc.sel, err)
			}
			if !got.Time.Equal(tc.want) {
				t.Errorf("Resolve(%q) = %s, want %s", tc.sel, got.Time, tc.want)
			}
			if got.CIDR != "10.0.0.0/24" {
				t.Errorf("Resolve(%q) crossed into %s", tc.sel, got.CIDR)
			}
		})
	}
}

func TestResolveWithNothingStored(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	if _, err := Resolve("10.0.0.0/24", "latest"); err == nil {
		t.Fatal("want an error when nothing is stored")
	} else if !strings.Contains(err.Error(), "narc subnet") {
		t.Errorf("error %q should say how to create one", err)
	}

	writeSnap(t, "10.0.0.0/24", time.Now(), "10.0.0.1")
	if _, err := Resolve("10.0.0.0/24", "prev"); err == nil {
		t.Error("want an error asking for 'prev' with only one sweep stored")
	}
}

// History must scope to one CIDR: diffing a network against another network's
// history would be a confidently wrong answer.
func TestHistoryIsScopedToOneCIDR(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	now := time.Now().Truncate(time.Second)
	writeSnap(t, "10.0.0.0/24", now)
	writeSnap(t, "10.0.0.0/24", now.Add(-time.Hour))
	writeSnap(t, "192.168.0.0/24", now)

	h, err := History("10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 2 {
		t.Fatalf("History = %d entries, want 2", len(h))
	}
	if !h[0].Time.After(h[1].Time) {
		t.Error("History must be newest-first")
	}
	for _, e := range h {
		if e.CIDR != "10.0.0.0/24" {
			t.Errorf("History returned %s", e.CIDR)
		}
	}
}

func TestCompare(t *testing.T) {
	a := &Snapshot{CIDR: "10.0.0.0/24", Time: time.Now().Add(-time.Hour), Hosts: []scan.Host{
		{IP: "10.0.0.1", Alive: true, OpenPorts: []int{22}},
		{IP: "10.0.0.2", Alive: true, MAC: "aa:bb:cc:dd:ee:ff"},
		{IP: "10.0.0.3", Alive: true},
		{IP: "10.0.0.9", Alive: false}, // never alive: invisible to both sides
	}}
	b := &Snapshot{CIDR: "10.0.0.0/24", Time: time.Now(), Hosts: []scan.Host{
		{IP: "10.0.0.1", Alive: true, OpenPorts: []int{22, 443}}, // changed
		{IP: "10.0.0.2", Alive: true, MAC: ""},                   // ARP aged out: NOT a change
		{IP: "10.0.0.4", Alive: true},                            // new
		// 10.0.0.3 is gone
	}}

	got := Compare(a, b)
	want := map[string]Change{"10.0.0.1": Changed, "10.0.0.3": Gone, "10.0.0.4": New}
	if len(got) != len(want) {
		t.Fatalf("Compare = %+v, want %d deltas", got, len(want))
	}
	for _, d := range got {
		if want[d.IP] != d.Change {
			t.Errorf("%s = %q, want %q", d.IP, d.Change, want[d.IP])
		}
	}
	// Sorted numerically, not lexically.
	for i := 1; i < len(got); i++ {
		if !ipLess(got[i-1].IP, got[i].IP) {
			t.Errorf("Compare is not IP-ordered: %s before %s", got[i-1].IP, got[i].IP)
		}
	}
	// The CHANGED entry must explain itself; NEW and GONE need no explanation.
	for _, d := range got {
		switch d.Change {
		case Changed:
			if len(d.Lines) == 0 {
				t.Errorf("%s is CHANGED with no explanation", d.IP)
			}
		default:
			if len(d.Lines) != 0 {
				t.Errorf("%s is %s but carries lines %v", d.IP, d.Change, d.Lines)
			}
		}
	}

	added, gone, changed := Counts(got)
	if added != 1 || gone != 1 || changed != 1 {
		t.Errorf("Counts = (%d,%d,%d), want (1,1,1)", added, gone, changed)
	}

	if Compare(nil, b) != nil || Compare(a, nil) != nil {
		t.Error("Compare with a nil side must return nothing")
	}
}

// Compare and the live sweep's Diff must never disagree — they share
// hostChanges precisely so that `narc diff` and the dashboard's CHANGED badge
// tell the same story.
func TestCompareAgreesWithDiff(t *testing.T) {
	a := &Snapshot{Hosts: []scan.Host{
		{IP: "10.0.0.1", Alive: true, OpenPorts: []int{22}},
		{IP: "10.0.0.2", Alive: true, MAC: "aa:bb:cc:dd:ee:ff"},
	}}
	cur := []scan.Host{
		{IP: "10.0.0.1", Alive: true, OpenPorts: []int{22, 443}},
		{IP: "10.0.0.2", Alive: true, MAC: ""},
	}
	b := &Snapshot{Hosts: cur}

	fromDiff := Diff(a, cur)
	for _, d := range Compare(a, b) {
		if fromDiff[d.IP] != d.Change {
			t.Errorf("%s: Compare says %q, Diff says %q", d.IP, d.Change, fromDiff[d.IP])
		}
	}
	if len(fromDiff) != len(Compare(a, b)) {
		t.Errorf("Diff has %d entries, Compare has %d", len(fromDiff), len(Compare(a, b)))
	}
}
