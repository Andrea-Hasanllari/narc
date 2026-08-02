//go:build linux

package platform

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// icmpSupport reports whether narc can actually send an ICMP echo request here.
//
// It decides by *sending one*, not by reasoning about the environment. Both
// obvious shortcuts are wrong in practice:
//
//   - euid: root inside a rootless container holds only a namespaced
//     CAP_NET_RAW, so raw sockets fail despite being "root".
//   - net.ipv4.ping_group_range: a container's /proc/sys can report a range that
//     has nothing to do with the netns the socket will actually use — observed
//     reporting 65534-65534 while unprivileged ICMP worked fine.
//
// Both mistakes were caught by narc contradicting itself: `narc caps` calling
// ICMP unavailable while `narc doctor` measured real gateway RTT on the same
// host. A diagnostic tool that disagrees with its own measurements is worse than
// one that measures less, so the measurement wins and the sysctl is demoted to
// explanatory context.
func icmpSupport() (bool, string) {
	// Test the same mode the sweep will use: privileged iff we're root.
	root := os.Geteuid() == 0

	if err := scan.CanSendICMP(root); err == nil {
		if root {
			return true, "raw sockets (running as root)"
		}
		return true, "unprivileged ICMP socket" + pingRangeNote()
	} else if root {
		return false, "root, but raw sockets are unavailable here " +
			"(namespaced CAP_NET_RAW in a rootless container?): " + err.Error()
	} else {
		return false, "needs root or CAP_NET_RAW" + pingRangeNote() + ": " + err.Error()
	}
}

// pingRangeNote describes net.ipv4.ping_group_range when readable — context for
// the probe result above, never a substitute for it.
func pingRangeNote() string {
	lo, hi, ok := pingGroupRange()
	if !ok {
		return ""
	}
	return fmt.Sprintf(" (net.ipv4.ping_group_range %d-%d)", lo, hi)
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
