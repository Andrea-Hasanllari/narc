//go:build linux

package platform

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// icmpSupport reports how narc can send ICMP echo on this host.
//
// Being non-root is *not* the same as being unable to ping. Linux exposes an
// unprivileged ICMP datagram socket gated by net.ipv4.ping_group_range, which
// most modern distributions open to every group. Reporting "unavailable"
// whenever we aren't root would be plainly wrong — and would contradict
// `narc doctor`, which measures real gateway RTT while unprivileged.
func icmpSupport() (bool, string) {
	if os.Geteuid() == 0 {
		return true, "raw sockets (running as root)"
	}
	lo, hi, ok := pingGroupRange()
	if !ok {
		return false, "not root, and net.ipv4.ping_group_range is unreadable"
	}
	for _, gid := range candidateGIDs() {
		if gid >= lo && gid <= hi {
			return true, fmt.Sprintf(
				"unprivileged ICMP socket (net.ipv4.ping_group_range %d-%d includes gid %d)", lo, hi, gid)
		}
	}
	return false, fmt.Sprintf(
		"needs root or CAP_NET_RAW — net.ipv4.ping_group_range %d-%d excludes this process's groups", lo, hi)
}

// candidateGIDs is every group that could grant ping access: the primary group
// plus supplementary groups, since the kernel checks all of them.
func candidateGIDs() []int {
	gids := []int{os.Getgid()}
	if extra, err := os.Getgroups(); err == nil {
		gids = append(gids, extra...)
	}
	return gids
}

func pingGroupRange() (lo, hi int, ok bool) {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ping_group_range")
	if err != nil {
		return 0, 0, false
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return 0, 0, false
	}
	lo, err1 := strconv.Atoi(f[0])
	hi, err2 := strconv.Atoi(f[1])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return lo, hi, true
}
