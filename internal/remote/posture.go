package remote

import (
	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/nic"
)

// Posture is what narc could establish about a remote host from one SSH
// collection: the same three things a local baseline records.
//
// Note what is *not* here, and why it can't be. Unit attribution needs the
// socket's cgroup id, which comes from netlink and has no /proc equivalent;
// pid attribution needs to walk /proc/<pid>/fd, which would be another hundred
// round trips and would still need root for other users' processes. So a remote
// posture has listeners without owners. That is a real reduction in fidelity
// and it is recorded in Limits rather than left for someone to notice later.
type Posture struct {
	Hostname  string
	Links     []nic.Link
	Listeners []conns.Socket
	Location  doctor.Location
	// Limits are the things this collection could not determine, phrased for a
	// reader. They end up in the baseline and in `narc compare`'s output.
	Limits []string
	// Unread is baseline.Baseline's field of that name.
	Unread []string
}
