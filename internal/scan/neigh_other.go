//go:build !linux

package scan

import "runtime"

// neighborTable has no implementation outside Linux yet. It returns an empty map
// rather than an error, because a sweep without MACs is still useful — but the
// gap is reported through NeighborSupport so callers can say *why* the column is
// blank. In a diagnostic tool a silent empty column is worse than an error:
// users draw conclusions from absence.
func neighborTable() map[string]string { return map[string]string{} }

// Neighbor mirrors the Linux type so callers compile everywhere; there is no
// portable ARP cache to fill it from. An empty result is the honest answer here
// (PORTING.md rule 4 allows it: a sweep without MACs is still useful, and every
// conflict check degrades to "not checked" rather than to "no conflicts").
type Neighbor struct {
	IP     string
	MAC    string
	Flags  int
	Device string
}

func (n Neighbor) Complete() bool  { return false }
func (n Neighbor) Permanent() bool { return false }

func Neighbors() []Neighbor { return nil }

// NeighborSupport reports whether this build can attribute MACs to IPs, and how.
func NeighborSupport() (bool, string) {
	return false, "no neighbor-table reader for " + runtime.GOOS +
		" (Linux reads /proc/net/arp — see PORTING.md)"
}
