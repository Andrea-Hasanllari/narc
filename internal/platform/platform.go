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
	"fmt"
	"os"
	"os/exec"
	"runtime"

	"narc/internal/conns"
	"narc/internal/scan"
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
	return []Capability{icmpCap(), neighborCap(), socketCap(), nmapCap()}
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

// icmpCap: raw-socket ICMP needs root or CAP_NET_RAW. Without it pro-bing falls
// back to unprivileged UDP echo, which many hosts simply don't answer — so a
// non-root run reports far fewer live hosts for reasons that have nothing to do
// with the network being scanned.
func icmpCap() Capability {
	c := Capability{
		Name:   "icmp-raw",
		Impact: "liveness degrades to TCP-only; RTT, loss and the ARP-derived MAC go missing",
	}
	if euid := os.Geteuid(); euid == 0 {
		c.Available, c.Detail = true, "running as root — raw sockets available"
	} else {
		c.Detail = fmt.Sprintf("euid %d: needs root or CAP_NET_RAW — re-run with sudo", euid)
	}
	return c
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
