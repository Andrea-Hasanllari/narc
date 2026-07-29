//go:build linux

package scan

import (
	"os"
	"strings"
)

// neighborTable reads the kernel ARP cache (/proc/net/arp) into an IP→MAC map.
// Our own sweep populates it for every on-subnet host, so this is a free L2
// enrichment once the sweep completes.
func neighborTable() map[string]string {
	m := map[string]string{}
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return m
	}
	for i, ln := range strings.Split(string(data), "\n") {
		if i == 0 { // header
			continue
		}
		f := strings.Fields(ln)
		if len(f) >= 4 && f[3] != "00:00:00:00:00:00" && strings.Contains(f[3], ":") {
			m[f[0]] = f[3]
		}
	}
	return m
}

// NeighborSupport reports whether this build can attribute MACs to IPs, and how.
func NeighborSupport() (bool, string) {
	return true, "kernel ARP cache (/proc/net/arp)"
}
