// Package platform enumerates, in one place, every OS- or dependency-gated
// facility narc relies on, and whether the running build can actually provide it.
//
// narc's supported target is Linux. Other platforms still compile, and report
// their gaps explicitly rather than silently returning empty results: in a
// diagnostic tool a blank column is worse than an error, because users draw
// conclusions from absence. Adding a platform means implementing the facilities
// listed here — see PORTING.md.
package platform

import (
	"os/exec"
	"runtime"
	"sync"

	"github.com/Andrea-Hasanllari/narc/internal/conflict"
	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/nic"
	"github.com/Andrea-Hasanllari/narc/internal/path"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// Capability is one facility narc uses, whether it's available on this host, and
// what the user loses when it isn't.
type Capability struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Detail    string `json:"detail"`           // how it's provided, or why it isn't
	Impact    string `json:"impact,omitempty"` // what degrades when unavailable
}

// Supported reports whether narc is running on its supported OS target.
func Supported() bool { return runtime.GOOS == "linux" }

// Capabilities probes every OS- and dependency-gated facility narc uses. Cheap
// enough to call on startup: two syscalls and a PATH lookup.
func Capabilities() []Capability {
	return []Capability{icmpCap(), pathCap(), neighborCap(), conflictCap(), linkCap(), socketCap(), nmapCap()}
}

// Missing returns only the capabilities that aren't available, for callers that
// just want to warn.
func Missing() []Capability {
	var out []Capability
	for _, c := range Capabilities() {
		if !c.Available {
			out = append(out, c)
		}
	}
	return out
}

// icmpCap reports whether narc can send ICMP echo at all — by raw socket as
// root, or via Linux's unprivileged ICMP socket otherwise. See icmp_*.go: the
// distinction matters because a non-root run on a normal distro still measures
// real RTT and loss, and claiming otherwise would misreport every host as
// ICMP-dead for reasons that have nothing to do with the network.
func icmpCap() Capability {
	ok, detail := icmpSupport()
	return Capability{
		Name:      "icmp",
		Available: ok,
		Detail:    detail,
		Impact:    "liveness degrades to TCP-only; RTT and packet loss go missing",
	}
}

// ICMPAvailable reports whether an ICMP probe result can be trusted. Callers use
// it to avoid the false-negative trap: with no way to send an echo request, an
// unanswered host is unknown, not down.
//
// Memoised — it sends a real loopback probe, and several checks ask.
func ICMPAvailable() bool {
	icmpOnce.Do(func() { icmpCached = icmpCap() })
	return icmpCached.Available
}

var (
	icmpOnce   sync.Once
	icmpCached Capability
)

// pathCap covers the hop walk and the path-MTU probe. Separate from icmp
// because they need strictly more than an echo request: IP_RECVERR to read ICMP
// errors off the socket's error queue. A kernel can permit one and not the
// other, and silently losing blackhole detection is exactly the kind of gap
// rule 3 exists to prevent.
func pathCap() Capability {
	ok, detail := path.Support()
	return Capability{
		Name:      "path-walk",
		Available: ok,
		Detail:    detail,
		Impact:    "narc path is unavailable: no hop list, and no detection of an MTU blackhole silently eating traffic",
	}
}

func neighborCap() Capability {
	ok, detail := scan.NeighborSupport()
	return Capability{
		Name:      "mac-attribution",
		Available: ok,
		Detail:    detail,
		Impact:    "the MAC column stays empty and the multi-ip flag can never fire",
	}
}

// linkCap covers the physical layer. It is listed separately from the others
// because its absence is uniquely misleading: without it every remaining check
// still passes on a machine whose cable is failing, and narc would report that
// machine as healthy.
func linkCap() Capability {
	ok, detail := nic.Support()
	return Capability{
		Name:      "link-counters",
		Available: ok,
		Detail:    detail,
		Impact:    "narc nic is unavailable: no wire errors, duplex mismatch or link flap — a failing cable would read as a healthy host",
	}
}

// conflictCap covers address-conflict detection. It shares the ARP cache with
// mac-attribution, so it is listed separately only because its absence costs
// something different: not a blank column, but a whole class of "it's
// intermittent" faults going unnamed.
func conflictCap() Capability {
	ok, detail := conflict.Support()
	return Capability{
		Name:      "address-conflicts",
		Available: ok,
		Detail:    detail,
		Impact:    "narc conflicts is unavailable: duplicate IPs, stolen addresses and netmask disagreements go undetected",
	}
}

func socketCap() Capability {
	ok, detail := conns.Support()
	return Capability{
		Name:      "socket-inspection",
		Available: ok,
		Detail:    detail,
		Impact:    "narc conns is unavailable: no CLOSE_WAIT pileups, port pressure or SYN storms",
	}
}

// nmapCap is not OS-gated but is the other place narc degrades, and it degrades
// quietly, so it belongs in the same report.
func nmapCap() Capability {
	c := Capability{
		Name:   "service-version",
		Impact: "host detail falls back to a banner grab and a well-known-port guess; TLS checks are unaffected",
	}
	if p, err := exec.LookPath("nmap"); err == nil {
		c.Available, c.Detail = true, "nmap at "+p
	} else {
		c.Detail = "nmap not on PATH"
	}
	return c
}
