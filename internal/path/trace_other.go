//go:build !linux

package path

import (
	"context"
	"errors"
	"runtime"
)

// Path walking is Linux-only. It rests on the unprivileged ICMP socket
// (net.ipv4.ping_group_range) and on IP_RECVERR / MSG_ERRQUEUE to read ICMP
// errors off the socket's error queue — the mechanism that makes both the TTL
// walk and the "fragmentation needed" MTU signal visible without root. Neither
// has a portable equivalent; see PORTING.md.
//
// These fail loudly rather than returning empty results (PORTING.md rule 4).
// A path walk that reports no hops and no blackhole would be read as "the path
// is fine", which is the one thing narc must never say by accident.

func Support() (bool, string) {
	return false, "path walking needs Linux ICMP sockets with IP_RECVERR (see PORTING.md); " +
		runtime.GOOS + " has no equivalent"
}

var errUnsupported = errors.New("path walking is not supported on " + runtime.GOOS + " (see PORTING.md)")

// Trace and ProbeMTU are the two probes; both refuse rather than returning empty.
func Trace(context.Context, string, Options) ([]Hop, error) { return nil, errUnsupported }

func ProbeMTU(context.Context, string, Options) (MTU, error) { return MTU{}, errUnsupported }

func systemResolvers() []string { return nil }
