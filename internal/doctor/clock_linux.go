//go:build linux

package doctor

import "golang.org/x/sys/unix"

// kernelSynced reads the kernel's NTP state. adjtimex with no modes set only
// reads, and needs no privilege. TIME_ERROR, or STA_UNSYNC in the status, is
// what every sync daemon clears once it has a source.
func kernelSynced() (synced, known bool) {
	var tx unix.Timex
	state, err := unix.Adjtimex(&tx)
	if err != nil {
		return false, false
	}
	return state != unix.TIME_ERROR && tx.Status&unix.STA_UNSYNC == 0, true
}
