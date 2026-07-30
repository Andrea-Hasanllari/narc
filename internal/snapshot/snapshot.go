// Package snapshot persists sweep results to disk so narc can answer the
// question that's usually the real one: "what changed since I was last here?"
package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"narc/internal/scan"
)

// Snapshot is one stored sweep.
type Snapshot struct {
	CIDR  string      `json:"cidr"`
	Time  time.Time   `json:"time"`
	Hosts []scan.Host `json:"hosts"`
}

// Change is the diff status of a host versus the previous snapshot.
type Change string

const (
	New     Change = "NEW"     // present now, absent before
	Gone    Change = "GONE"    // present before, absent now
	Changed Change = "CHANGED" // identity or exposure differs — see hostChanges
)

// Dir is where snapshots live: $XDG_DATA_HOME/narc/snapshots, falling back to
// ~/.local/share/narc/snapshots. Per the XDG Base Directory spec a relative
// $XDG_DATA_HOME is invalid and must be ignored.
func Dir() string {
	if x := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(x) {
		return filepath.Join(x, "narc", "snapshots")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "narc", "snapshots")
	}
	return filepath.Join(home, ".local", "share", "narc", "snapshots")
}

func slug(cidr string) string {
	r := strings.NewReplacer("/", "_", ":", "_")
	return r.Replace(cidr)
}

// DefaultKeep is how many timestamped snapshots per CIDR survive a Save.
//
// Snapshots used to accumulate without limit: one new file per sweep, forever
// (⑪). `watch -n5 narc subnet` overnight left tens of thousands of them. Twenty
// is enough to see a week of daily sweeps or an afternoon of hourly ones, which
// is the horizon "what changed since I was last here?" actually spans.
const DefaultKeep = 20

// stamp is the timestamp layout in snapshot filenames. It has to sort
// lexicographically in time order, which is why it isn't RFC 3339 (a colon is
// not a portable filename character, and slug() already spends the underscore).
const stamp = "20060102T150405"

// latestSuffix names the stable pointer to the most recent sweep of a CIDR.
// It is not a timestamped snapshot and is never counted or pruned as one.
const latestSuffix = "-latest.json"

// Save writes a snapshot for the given CIDR, stamped with the current time,
// then prunes that CIDR back to DefaultKeep.
//
// A failed prune is deliberately not a failed Save: running out of retention is
// not a reason to lose the sweep the user just ran.
func Save(cidr string, hosts []scan.Host) error {
	dir := Dir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	snap := Snapshot{CIDR: cidr, Time: time.Now(), Hosts: hosts}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	// 0600, not 0644: these files hold hostnames and MAC addresses of whatever
	// network narc was pointed at, which on a consultant's laptop is a client's.
	name := slug(cidr) + "-" + snap.Time.Format(stamp) + ".json"
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, slug(cidr)+latestSuffix), data, 0o600); err != nil {
		return err
	}
	_, _, _ = Prune(cidr, DefaultKeep, 0)
	return nil
}

// Entry is one stored snapshot file.
type Entry struct {
	Path  string    `json:"path"`
	CIDR  string    `json:"cidr"`
	Time  time.Time `json:"time"`
	Hosts int       `json:"hosts"`
	Size  int64     `json:"size"`
}

// parseName pulls the CIDR slug and timestamp back out of a snapshot filename.
// ok is false for anything that isn't a timestamped snapshot — notably the
// "-latest" pointers, and any unrelated file that wandered into the directory.
//
// The slug is used for grouping rather than decoded back into a CIDR: slug()
// maps both "/" and ":" onto "_", so the transform doesn't invert. The real
// CIDR is read from inside the file, where it was stored verbatim.
func parseName(base string) (slug string, ts time.Time, ok bool) {
	if !strings.HasSuffix(base, ".json") || strings.HasSuffix(base, latestSuffix) {
		return "", time.Time{}, false
	}
	body := strings.TrimSuffix(base, ".json")
	i := strings.LastIndex(body, "-")
	if i < 1 {
		return "", time.Time{}, false
	}
	ts, err := time.ParseInLocation(stamp, body[i+1:], time.Local)
	if err != nil {
		return "", time.Time{}, false
	}
	return body[:i], ts, true
}

// List returns every stored snapshot, newest first. Unreadable or malformed
// files are skipped rather than failing the listing: the point of `snapshots
// ls` is to show you what is on disk so you can decide what to delete, and one
// corrupt file must not hide the other nineteen.
func List() ([]Entry, error) {
	dir := Dir()
	des, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Entry
	for _, de := range des {
		if de.IsDir() {
			continue
		}
		_, ts, ok := parseName(de.Name())
		if !ok {
			continue
		}
		path := filepath.Join(dir, de.Name())
		e := Entry{Path: path, Time: ts}
		if fi, err := de.Info(); err == nil {
			e.Size = fi.Size()
		}
		if data, err := os.ReadFile(path); err == nil {
			var s Snapshot
			if json.Unmarshal(data, &s) == nil {
				e.CIDR = s.CIDR
				e.Hosts = len(s.Hosts)
			}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out, nil
}

// Prune enforces retention and reports what it removed.
//
// cidr == "" means every CIDR; otherwise only that one. keep is how many of the
// newest snapshots per CIDR to spare (keep <= 0 spares none). maxAge, when
// non-zero, additionally removes anything older than it regardless of keep.
//
// The "-latest" pointers are never touched here — they are what LoadLatest
// diffs against, and deleting them silently would turn every subsequent sweep's
// hosts into NEW. Purge is the call that removes those, because that is a
// deliberate act.
func Prune(cidr string, keep int, maxAge time.Duration) (removed int, freed int64, err error) {
	doomed, err := selectForPrune(cidr, keep, maxAge)
	if err != nil {
		return 0, 0, err
	}
	for _, e := range doomed {
		if rmErr := os.Remove(e.path); rmErr != nil {
			err = errors.Join(err, rmErr)
			continue
		}
		removed++
		freed += e.size
	}
	return removed, freed, err
}

// WouldPrune is Prune's dry run: the same selection, nothing deleted. Retention
// on someone's only record of a client network deserves a way to look first.
func WouldPrune(cidr string, keep int, maxAge time.Duration) ([]Entry, error) {
	doomed, err := selectForPrune(cidr, keep, maxAge)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(doomed))
	for _, e := range doomed {
		out = append(out, Entry{Path: e.path, Time: e.ts, Size: e.size})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out, nil
}

// selectForPrune picks the files that retention says must go, newest-first
// within each CIDR so that "keep" always spares the most recent sweeps.
func selectForPrune(cidr string, keep int, maxAge time.Duration) ([]rawEntry, error) {
	entries, err := listRaw(cidr)
	if err != nil {
		return nil, err
	}
	cutoff := time.Time{}
	if maxAge > 0 {
		cutoff = time.Now().Add(-maxAge)
	}

	bySlug := map[string][]rawEntry{}
	for _, e := range entries {
		bySlug[e.slug] = append(bySlug[e.slug], e)
	}
	var out []rawEntry
	for _, group := range bySlug {
		// newest first, so everything from index `keep` on is surplus
		sort.Slice(group, func(i, j int) bool { return group[i].ts.After(group[j].ts) })
		for i, e := range group {
			tooMany := keep <= 0 || i >= keep
			tooOld := !cutoff.IsZero() && e.ts.Before(cutoff)
			if tooMany || tooOld {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

// Purge deletes every snapshot for a CIDR — or for all of them when cidr is ""
// — including the "-latest" pointers. This is the privacy exit: narc's
// snapshots hold hostnames and MAC addresses of whatever network it was pointed
// at, and someone who carries this tool between customer sites needs one
// command that leaves nothing behind.
func Purge(cidr string) (removed int, freed int64, err error) {
	entries, err := listRaw(cidr)
	if err != nil {
		return 0, 0, err
	}
	if cidr != "" {
		// the pointer isn't a timestamped snapshot, so listRaw skipped it
		p := filepath.Join(Dir(), slug(cidr)+latestSuffix)
		if fi, statErr := os.Stat(p); statErr == nil {
			entries = append(entries, rawEntry{path: p, size: fi.Size()})
		}
	} else {
		des, _ := os.ReadDir(Dir())
		for _, de := range des {
			if de.IsDir() || !strings.HasSuffix(de.Name(), latestSuffix) {
				continue
			}
			p := filepath.Join(Dir(), de.Name())
			e := rawEntry{path: p}
			if fi, statErr := de.Info(); statErr == nil {
				e.size = fi.Size()
			}
			entries = append(entries, e)
		}
	}
	for _, e := range entries {
		if rmErr := os.Remove(e.path); rmErr != nil {
			err = errors.Join(err, rmErr)
			continue
		}
		removed++
		freed += e.size
	}
	return removed, freed, err
}

// rawEntry is a snapshot file identified from its name alone — no read, no
// unmarshal. Retention only needs the name, and pruning a directory of tens of
// thousands of files shouldn't parse tens of thousands of host lists.
type rawEntry struct {
	path string
	slug string
	ts   time.Time
	size int64
}

func listRaw(cidr string) ([]rawEntry, error) {
	dir := Dir()
	des, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	want := ""
	if cidr != "" {
		want = slug(cidr)
	}
	var out []rawEntry
	for _, de := range des {
		if de.IsDir() {
			continue
		}
		sl, ts, ok := parseName(de.Name())
		if !ok || (want != "" && sl != want) {
			continue
		}
		e := rawEntry{path: filepath.Join(dir, de.Name()), slug: sl, ts: ts}
		if fi, err := de.Info(); err == nil {
			e.size = fi.Size()
		}
		out = append(out, e)
	}
	return out, nil
}

// LoadLatest returns the most recent stored snapshot for a CIDR, or nil if none.
func LoadLatest(cidr string) (*Snapshot, error) {
	path := filepath.Join(Dir(), slug(cidr)+"-latest.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Diff compares the current alive hosts against a previous snapshot and returns
// an IP→Change map. Only meaningful changes are reported.
func Diff(prev *Snapshot, cur []scan.Host) map[string]Change {
	out := map[string]Change{}
	if prev == nil {
		return out
	}
	prevByIP := map[string]scan.Host{}
	for _, h := range prev.Hosts {
		if h.Alive {
			prevByIP[h.IP] = h
		}
	}
	curByIP := map[string]scan.Host{}
	for _, h := range cur {
		if h.Alive {
			curByIP[h.IP] = h
		}
	}
	for ip, ch := range curByIP {
		ph, existed := prevByIP[ip]
		switch {
		case !existed:
			out[ip] = New
		default:
			if _, material := hostChanges(ph, ch); material {
				out[ip] = Changed
			}
		}
	}
	for ip := range prevByIP {
		if _, ok := curByIP[ip]; !ok {
			out[ip] = Gone
		}
	}
	return out
}

// HostDiff explains, in plain English, how one host's current state differs
// from its record in the previous snapshot. Empty if there's no previous
// snapshot, the host is new to it, or nothing meaningful changed.
func HostDiff(prev *Snapshot, ip string, cur scan.Host) []string {
	if prev == nil {
		return nil
	}
	var ph scan.Host
	found := false
	for _, h := range prev.Hosts {
		if h.IP == ip {
			ph = h
			found = true
			break
		}
	}
	if !found {
		return []string{fmt.Sprintf("new host — not present in the snapshot from %s", prev.Time.Format("2006-01-02 15:04"))}
	}

	out, _ := hostChanges(ph, cur)
	if len(out) == 0 {
		return []string{"no change vs. snapshot from " + prev.Time.Format("2006-01-02 15:04")}
	}
	return out
}

// hostChanges compares two observations of the same host. It returns plain
// English descriptions of everything that differs, plus whether any of them is
// *material* — a change to the host's identity or exposure, as opposed to a
// transient change in reachability.
//
// This is the single comparison body behind both Diff and HostDiff. They used
// to disagree, and Diff had the bug: it compared `ph.MAC != ch.MAC` raw, so a
// host whose ARP entry aged out between sweeps went from "aa:bb:…" to "" and
// was reported CHANGED. **Unknown is never a change.** MAC comes from the
// opportunistic ARP cache and Hostname from whichever of NetBIOS/mDNS/DNS
// answered first; either can be empty simply because nothing answered this
// time, which says nothing about the host.
//
// Ports are the exception: an empty port list is a real observation (narc
// probed and found nothing open), not a missing one, so it is compared as-is.
//
// ICMP transitions are reported but are *not* material. A host that drops a
// ping under load would otherwise flip to CHANGED and back every sweep,
// drowning the signal that CHANGED exists to carry.
func hostChanges(prev, cur scan.Host) (lines []string, material bool) {
	added, removed := portDiff(prev.OpenPorts, cur.OpenPorts)
	if len(added) > 0 {
		lines = append(lines, fmt.Sprintf("+ ports opened: %s", portsKey(added)))
		material = true
	}
	if len(removed) > 0 {
		lines = append(lines, fmt.Sprintf("- ports closed: %s", portsKey(removed)))
		material = true
	}
	if prev.MAC != "" && cur.MAC != "" && prev.MAC != cur.MAC {
		lines = append(lines, fmt.Sprintf("MAC changed: %s → %s", prev.MAC, cur.MAC))
		material = true
	}
	if prev.Hostname != "" && cur.Hostname != "" && prev.Hostname != cur.Hostname {
		lines = append(lines, fmt.Sprintf("hostname changed: %q → %q", prev.Hostname, cur.Hostname))
		material = true
	}
	if prev.ICMP && !cur.ICMP {
		lines = append(lines, "ICMP stopped responding (was pingable last time)")
	}
	if !prev.ICMP && cur.ICMP {
		lines = append(lines, "ICMP started responding (was filtered last time)")
	}
	return lines, material
}

// portDiff returns ports present in b but not a (added) and in a but not b (removed).
func portDiff(a, b []int) (added, removed []int) {
	inA := make(map[int]bool, len(a))
	for _, p := range a {
		inA[p] = true
	}
	inB := make(map[int]bool, len(b))
	for _, p := range b {
		inB[p] = true
	}
	for _, p := range b {
		if !inA[p] {
			added = append(added, p)
		}
	}
	for _, p := range a {
		if !inB[p] {
			removed = append(removed, p)
		}
	}
	sort.Ints(added)
	sort.Ints(removed)
	return added, removed
}

func portsKey(p []int) string {
	c := append([]int(nil), p...)
	sort.Ints(c)
	parts := make([]string, len(c))
	for i, v := range c {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ",")
}
