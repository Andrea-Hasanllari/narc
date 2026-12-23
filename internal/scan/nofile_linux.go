//go:build linux

package scan

import "syscall"

// openFileLimit is how many files, sockets included, this process may have
// open. Go raises the soft limit to the hard one at the start.
func openFileLimit() int {
	var l syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &l); err != nil || l.Cur > 1<<20 {
		return 1 << 20
	}
	return int(l.Cur)
}
