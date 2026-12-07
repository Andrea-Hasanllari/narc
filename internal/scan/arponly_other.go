//go:build !linux

package scan

import "time"

// confirmedNeighbors has no implementation outside Linux; a sweep there simply
// cannot find hosts that answer only ARP. See PORTING.md.
func confirmedNeighbors(time.Duration) map[string]string { return nil }

// NeighborMACs has no implementation outside Linux.
func NeighborMACs() map[string]string { return nil }
