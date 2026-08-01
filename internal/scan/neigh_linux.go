//go:build linux

package scan

import (
	"os"
	"strconv"
	"strings"
)

// ARP cache flags from linux/if_arp.h. The kernel writes them as hex in
// /proc/net/arp's third column.
const (
	atfCom  = 0x02 // the entry is complete: something answered
	atfPerm = 0x04 // statically configured, never expires
)

// Neighbor is one row of the kernel ARP cache. Unlike neighborTable's IP→MAC
// map this keeps the rows narc would otherwise throw away — incomplete entries
// (we asked and nothing answered) and the device the entry was learned on,
// which is what makes "this address is not on the wire it claims to be" a
// detectable condition.
type Neighbor struct {
	IP     string
	MAC    string
	Flags  int
	Device string
}

// Complete reports whether something actually answered for this address.
func (n Neighbor) Complete() bool { return n.Flags&atfCom != 0 }

// Permanent reports a statically configured entry, which never ages out and so
// says nothing about whether the device is currently present.
func (n Neighbor) Permanent() bool { return n.Flags&atfPerm != 0 }

// Neighbors reads the kernel ARP cache. It is the single parser for
// /proc/net/arp; neighborTable is a projection of it.
func Neighbors() []Neighbor {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil
	}
	var out []Neighbor
	for i, ln := range strings.Split(string(data), "\n") {
		if i == 0 { // header
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 6 {
			continue
		}
		flags, err := strconv.ParseInt(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err != nil {
			continue
		}
		out = append(out, Neighbor{IP: f[0], MAC: f[3], Flags: int(flags), Device: f[5]})
	}
	return out
}

// neighborTable reads the kernel ARP cache into an IP→MAC map. Our own sweep
// populates it for every on-subnet host, so this is a free L2 enrichment once
// the sweep completes. Incomplete entries carry no MAC and are dropped here —
// callers that care about them use Neighbors directly.
func neighborTable() map[string]string {
	m := map[string]string{}
	for _, n := range Neighbors() {
		if n.MAC != "00:00:00:00:00:00" && strings.Contains(n.MAC, ":") && n.Complete() {
			m[n.IP] = n.MAC
		}
	}
	return m
}

// NeighborSupport reports whether this build can attribute MACs to IPs, and how.
func NeighborSupport() (bool, string) {
	return true, "kernel ARP cache (/proc/net/arp)"
}
