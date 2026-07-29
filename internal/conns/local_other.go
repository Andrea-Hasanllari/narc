//go:build !linux

package conns

import (
	"fmt"
	"runtime"
)

// newLocal has no implementation outside Linux yet. Unlike the neighbor table,
// there is no useful degraded form of a socket inspector — without the socket
// table there is nothing to report — so this fails loudly instead of returning
// an empty result that would read as "no problems found".
func newLocal(opts Options) (Collector, error) {
	return nil, fmt.Errorf("conns: socket inspection is not implemented on %s yet "+
		"(Linux reads /proc/net/* — see PORTING.md)", runtime.GOOS)
}

// Support reports whether this build can read the host's socket table, and how.
func Support() (bool, string) {
	return false, "no socket-table reader for " + runtime.GOOS +
		" (Linux reads /proc/net/* — see PORTING.md)"
}
