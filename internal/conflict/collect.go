package conflict

import (
	"context"
	"net"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// Collect samples the neighbour table across the observation window and
// analyses the result.
//
// Sampling is what separates a duplicate address from a legitimate DHCP
// reassignment: both change the MAC behind an address, but a duplicate does it
// continuously, because both devices answer every ARP request. narc reports
// only what changed inside its own window, so a lease that moved last Tuesday
// is invisible here — as it should be.
func Collect(ctx context.Context, o Options) *Report {
	if o.Samples < 2 {
		o.Samples = 2
	}
	gap := o.Interval / time.Duration(o.Samples-1)

	var samples []Sample
	for i := 0; i < o.Samples; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				// Analyse what we have. One sample still supports every check
				// except the duplicate detection, and Analyze says so.
				r := Analyze(samples, o)
				r.Skipped = append(r.Skipped,
					"interrupted before the full observation window — a duplicate address that flaps slowly could have been missed")
				return r
			case <-time.After(gap):
			}
		}
		samples = append(samples, Sample{At: time.Now(), Neighbors: scan.Neighbors()})
	}
	return Analyze(samples, o)
}

// LocalIPv4 returns this host's own IPv4 addresses, so a neighbour answering
// for one of them can be recognised as the theft it is.
func LocalIPv4() []string {
	var out []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				out = append(out, n.IP.String())
			}
		}
	}
	return out
}

// Support reports whether conflict detection can work here. It rides on the
// same ARP cache the sweep uses, so it is available wherever that is.
func Support() (bool, string) {
	ok, detail := scan.NeighborSupport()
	if !ok {
		return false, detail
	}
	return true, detail + " sampled over time"
}
