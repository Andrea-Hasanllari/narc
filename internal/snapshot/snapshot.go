// Package snapshot persists sweep results to disk so narc can answer the
// question that's usually the real one: "what changed since I was last here?"
package snapshot

import (
	"encoding/json"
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
	Changed Change = "CHANGED" // open ports or MAC differ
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

// Save writes a snapshot for the given CIDR, stamped with the current time.
func Save(cidr string, hosts []scan.Host) error {
	dir := Dir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	snap := Snapshot{CIDR: cidr, Time: time.Now(), Hosts: hosts}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	name := slug(cidr) + "-" + snap.Time.Format("20060102T150405") + ".json"
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
		return err
	}
	// keep a stable "latest" pointer for quick diffing
	return os.WriteFile(filepath.Join(dir, slug(cidr)+"-latest.json"), data, 0o644)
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
		case portsKey(ph.OpenPorts) != portsKey(ch.OpenPorts) || ph.MAC != ch.MAC:
			out[ip] = Changed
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

	var out []string
	added, removed := portDiff(ph.OpenPorts, cur.OpenPorts)
	if len(added) > 0 {
		out = append(out, fmt.Sprintf("+ ports opened: %s", portsKey(added)))
	}
	if len(removed) > 0 {
		out = append(out, fmt.Sprintf("- ports closed: %s", portsKey(removed)))
	}
	if ph.MAC != "" && cur.MAC != "" && ph.MAC != cur.MAC {
		out = append(out, fmt.Sprintf("MAC changed: %s → %s", ph.MAC, cur.MAC))
	}
	if ph.Hostname != "" && cur.Hostname != "" && ph.Hostname != cur.Hostname {
		out = append(out, fmt.Sprintf("hostname changed: %q → %q", ph.Hostname, cur.Hostname))
	}
	if ph.ICMP && !cur.ICMP {
		out = append(out, "ICMP stopped responding (was pingable last time)")
	}
	if !ph.ICMP && cur.ICMP {
		out = append(out, "ICMP started responding (was filtered last time)")
	}
	if len(out) == 0 {
		return []string{"no change vs. snapshot from " + prev.Time.Format("2006-01-02 15:04")}
	}
	return out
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
