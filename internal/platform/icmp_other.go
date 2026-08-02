//go:build !linux

package platform

import (
	"os"
	"runtime"

	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// icmpSupport outside Linux decides the same way: by sending a probe. There's no
// portable equivalent of net.ipv4.ping_group_range to consult even as context.
func icmpSupport() (bool, string) {
	root := os.Geteuid() == 0
	if err := scan.CanSendICMP(root); err == nil {
		if root {
			return true, "raw sockets (running as root)"
		}
		return true, "unprivileged ICMP socket"
	} else {
		return false, "cannot send ICMP on " + runtime.GOOS + ": " + err.Error()
	}
}
