//go:build !linux

package platform

import (
	"os"
	"runtime"
)

// icmpSupport outside Linux only knows about the root case: there's no portable
// equivalent of net.ipv4.ping_group_range to consult.
func icmpSupport() (bool, string) {
	if os.Geteuid() == 0 {
		return true, "raw sockets (running as root)"
	}
	return false, "not root, and " + runtime.GOOS +
		" has no known unprivileged-ICMP check (see PORTING.md)"
}
