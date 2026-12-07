// Package conflict finds the self-inflicted wounds — the failures a plant
// technician hits constantly and cannot name, because the symptom ("it's
// intermittent") never points at the cause.
//
// All of it comes from the kernel ARP cache, which narc's sweep already
// populates. Nothing here sends a packet of its own.
//
// # The hard part is not detecting, it is not crying wolf
//
// A duplicate IP looks exactly like three legitimate, extremely common things,
// and a tool that reports all four the same way gets switched off:
//
//   - **VRRP / HSRP / CARP failover.** A virtual address moving between routers
//     changes its MAC on purpose, often several times a day. These protocols use
//     reserved OUIs, so narc recognises them by address and reports a failover
//     as a failover.
//   - **DHCP reassignment.** A lease expiring and the address going to a
//     different machine changes the MAC legitimately — but slowly. A duplicate
//     address flaps within *seconds*, because both hosts answer every ARP
//     request. Sampling over a short window separates them: narc reports what it
//     saw inside its own observation window, not what changed since boot.
//   - **A router doing proxy ARP**, which legitimately answers for addresses
//     that are not its own.
//
// So the escalation rule mirrors nic's: report what was measured, name the
// benign explanations that fit, and only call something broken when the benign
// explanations don't.
package conflict

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/scan"

	"github.com/Andrea-Hasanllari/narc/internal/oui"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// Severity mirrors doctor's levels without importing it.
type Severity int

const (
	Info Severity = iota
	Warning
	Critical
)

func (s Severity) String() string {
	switch s {
	case Critical:
		return "CRITICAL"
	case Warning:
		return "WARNING"
	default:
		return "INFO"
	}
}

func (s Severity) MarshalJSON() ([]byte, error) {
	return []byte(`"` + map[Severity]string{Info: "info", Warning: "warning", Critical: "critical"}[s] + `"`), nil
}

// Finding is one conflict and what to do about it. As everywhere else in narc,
// it cannot exist without a remedy.
type Finding struct {
	Severity Severity `json:"severity"`
	Kind     string   `json:"kind"`
	Subject  string   `json:"subject"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail,omitempty"`
	Evidence string   `json:"evidence,omitempty"`
	Remedy   string   `json:"remedy"`
}

// Report is one conflicts run.
type Report struct {
	CollectedAt time.Time     `json:"collected_at"`
	Interval    time.Duration `json:"interval_ns"`
	Samples     int           `json:"samples"`
	Iface       string        `json:"iface,omitempty"`
	Subnet      string        `json:"subnet,omitempty"`
	Neighbors   int           `json:"neighbors"`
	Findings    []Finding     `json:"findings"`
	Skipped     []string      `json:"skipped"`
}

// Options tunes the observation.
type Options struct {
	// Interval is the total observation window. A duplicate address reveals
	// itself by flapping within seconds; a longer window catches slower ones at
	// the cost of also catching legitimate DHCP churn.
	Interval time.Duration
	// Samples is how many times the ARP cache is read across the window.
	Samples int
	// Iface and Subnet are this host's position, used to decide what "on our
	// wire" and "outside our subnet" mean. Empty disables those checks rather
	// than guessing.
	Iface  string
	Subnet string
	// LocalIPs are this host's own addresses. An address of ours answered by
	// somebody else's MAC is the most serious case this package detects.
	LocalIPs []string
	// OnLink are the IPv4 prefixes this host's own routing table sends
	// straight out Iface with no gateway — "0.0.0.0/0" for `default dev
	// eth0`. This host ARPs for those addresses itself, so an answer from
	// outside Subnet is the route working (proxy ARP, or a network that
	// really is on this wire), not a netmask disagreement.
	OnLink []string
}

// DefaultOptions returns field-sane settings.
func DefaultOptions() Options {
	return Options{Interval: 3 * time.Second, Samples: 4}
}

// virtualOUIs are the address prefixes that redundancy protocols use for
// virtual routers. A MAC change within one of these is a failover, which is the
// system working, not a conflict.
var virtualOUIs = map[string]string{
	"00:00:5e:00:01": "VRRP (IPv4 virtual router)",
	"00:00:5e:00:02": "VRRP (IPv6 virtual router)",
	"00:00:0c:07:ac": "HSRP (Cisco)",
	"00:00:0c:9f":    "HSRP v2 (Cisco)",
	"00:00:5e:00:11": "CARP",
}

// virtualKind names the redundancy protocol a MAC belongs to, if any.
func virtualKind(mac string) string {
	m := strings.ToLower(mac)
	for prefix, name := range virtualOUIs {
		if strings.HasPrefix(m, prefix) {
			return name
		}
	}
	return ""
}

// Sample is one reading of the neighbour table.
type Sample struct {
	At        time.Time
	Neighbors []scan.Neighbor
}

// Analyze turns a series of ARP samples into findings. It is separated from the
// sampling so the judgement can be tested against tables no laptop will produce
// on demand — a duplicate address being the obvious one.
func Analyze(samples []Sample, o Options) *Report {
	r := &Report{
		CollectedAt: time.Now(), Samples: len(samples),
		Iface: o.Iface, Subnet: o.Subnet,
	}
	if len(samples) == 0 {
		r.Skipped = append(r.Skipped, "no ARP samples were taken")
		return r
	}
	r.Interval = samples[len(samples)-1].At.Sub(samples[0].At)
	// The checks that aren't about change over time run against every neighbour
	// seen during the window, not just the last reading. ARP entries age out —
	// on a quiet segment an address can vanish from the cache between two
	// samples — and judging only the final table would silently drop whatever
	// was there a second ago. "Something answered for our address at some point
	// in the last three seconds" is the fact worth reporting.
	last := Sample{At: samples[len(samples)-1].At, Neighbors: mergeNeighbors(samples)}
	r.Neighbors = len(last.Neighbors)

	if len(last.Neighbors) == 0 {
		r.Skipped = append(r.Skipped,
			"the ARP cache is empty — nothing has been talked to recently, so there is nothing to check. "+
				"Run a sweep first (narc subnet <CIDR>) and try again")
		return r
	}

	analyzeDuplicates(samples, o, r)
	analyzeLocalClaims(last, o, r)
	analyzeSubnet(last, o, r)
	analyzeSharedMAC(last, r)

	sort.SliceStable(r.Findings, func(i, j int) bool {
		if r.Findings[i].Severity != r.Findings[j].Severity {
			return r.Findings[i].Severity > r.Findings[j].Severity
		}
		return r.Findings[i].Subject < r.Findings[j].Subject
	})
	return r
}

// analyzeDuplicates is the finding this package exists for: one address, more
// than one device answering for it.
func analyzeDuplicates(samples []Sample, o Options, r *Report) {
	// Every MAC seen for each address, keyed by address *and* interface. The
	// interface matters: one address reachable through two different links is
	// legitimate multi-path, not a duplicate. A duplicate is two devices
	// answering on the same wire.
	type where struct{ ip, dev string }
	seen := map[where][]string{}
	for _, s := range samples {
		for _, n := range s.Neighbors {
			if !n.Complete() || n.MAC == "" || n.MAC == "00:00:00:00:00:00" {
				continue
			}
			k := where{n.IP, n.Device}
			cur := seen[k]
			if len(cur) == 0 || cur[len(cur)-1] != n.MAC {
				seen[k] = append(cur, n.MAC)
			}
		}
	}

	for w, macs := range seen {
		ip := w.ip
		distinct := uniq(macs)
		if len(distinct) < 2 {
			continue
		}
		window := r.Interval.Round(100 * time.Millisecond)

		// A redundancy protocol moving its own virtual address is the system
		// working. Say so plainly instead of raising an alarm someone has to
		// spend an afternoon dismissing.
		if kind := firstVirtual(distinct); kind != "" {
			r.Findings = append(r.Findings, Finding{
				Severity: Info, Kind: "vrrp-failover", Subject: ip,
				Title:    fmt.Sprintf("%s moved between %d MACs — this is %s, not a conflict", ip, len(distinct), kind),
				Detail:   "a virtual address changing MAC is how redundancy protocols fail over. narc recognises the reserved OUI and is not calling this a duplicate.",
				Evidence: fmt.Sprintf("MACs %s within %s", strings.Join(distinct, " → "), window),
				Remedy:   "no action — but if you did not expect a failover here, ask why the primary went away",
			})
			continue
		}

		r.Findings = append(r.Findings, Finding{
			Severity: Critical, Kind: "duplicate-ip", Subject: ip,
			Title: fmt.Sprintf("%s is claimed by %d different devices", ip, len(distinct)),
			Detail: "two machines are answering for the same address, so traffic goes to whichever replied last. " +
				"The symptom is intermittent, unrepeatable loss that follows no pattern — connections that work, " +
				"then don't, then do. It is the classic result of configuring a replacement device from a photograph of the old one.",
			Evidence: fmt.Sprintf("MACs %s on %s, all within %s",
				strings.Join(withVendors(distinct), " and "), w.dev, window),
			Remedy: fmt.Sprintf("find both devices and change one: `ip neigh show %s` here, then the switch's "+
				"MAC-address table to get the port for each. Check the DHCP server for a static lease that "+
				"overlaps a hand-configured address — that is the usual cause", ip),
		})
	}
}

// analyzeLocalClaims: somebody else is answering for an address this host owns.
// This is the most serious form of duplicate address, because the machine
// running narc is one of the two victims and its own traffic is affected.
func analyzeLocalClaims(last Sample, o Options, r *Report) {
	if len(o.LocalIPs) == 0 {
		return
	}
	mine := map[string]bool{}
	for _, ip := range o.LocalIPs {
		mine[ip] = true
	}
	for _, n := range last.Neighbors {
		if !mine[n.IP] || !n.Complete() {
			continue
		}
		// The kernel does not normally hold an ARP entry for its own address,
		// so one being here at all means something on the wire answered for it.
		r.Findings = append(r.Findings, Finding{
			Severity: Critical, Kind: "address-stolen", Subject: n.IP,
			Title:    fmt.Sprintf("%s is this host's own address, and something else is answering for it", n.IP),
			Detail:   "another device on this segment is configured with an address that belongs to this machine. Both will see traffic disappear unpredictably.",
			Evidence: fmt.Sprintf("ARP entry for our own %s → %s on %s", n.IP, n.MAC, n.Device),
			Remedy: fmt.Sprintf("identify the other device by its MAC, %s, in the switch's MAC-address table, "+
				"and change whichever of the two is wrong", withVendor(n.MAC)),
		})
	}
}

// analyzeSubnet finds neighbours that answer on our wire from outside the
// subnet this host thinks it is on. Somebody's netmask is wrong — possibly
// ours — or two networks are sharing one physical segment.
func analyzeSubnet(last Sample, o Options, r *Report) {
	if o.Subnet == "" {
		r.Skipped = append(r.Skipped,
			"this host's subnet is unknown, so netmask disagreements were not checked")
		return
	}
	_, netw, err := net.ParseCIDR(o.Subnet)
	if err != nil {
		return
	}
	var onLink []*net.IPNet
	for _, c := range o.OnLink {
		if _, n, err := net.ParseCIDR(c); err == nil {
			onLink = append(onLink, n)
		}
	}
	routedHere := func(ip net.IP) bool {
		for _, n := range onLink {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}

	var strangers []string
	for _, n := range last.Neighbors {
		if !n.Complete() || (o.Iface != "" && n.Device != o.Iface) {
			continue
		}
		ip := net.ParseIP(n.IP)
		if ip == nil || ip.To4() == nil {
			continue
		}
		if !netw.Contains(ip) && !routedHere(ip) {
			strangers = append(strangers, n.IP+" ("+n.MAC+")")
		}
	}
	if len(strangers) == 0 {
		return
	}
	sort.Strings(strangers)
	r.Findings = append(r.Findings, Finding{
		Severity: Warning, Kind: "foreign-subnet", Subject: o.Iface,
		Title: fmt.Sprintf("%s outside %s %s answering on %s",
			words.Count(len(strangers), "address", "addresses"), o.Subnet,
			words.Noun(len(strangers), "is", "are"), nz(o.Iface, "this interface")),
		Detail: "a device on this physical segment is using an address from a different network. " +
			"Either its netmask disagrees with this host's, or two networks share one wire. Hosts on the " +
			"wrong side of the disagreement can reach some of their neighbours and not others, which is " +
			"maddening to diagnose by hand and instant to see here.",
		Evidence: strings.Join(strangers, ", "),
		Remedy: fmt.Sprintf("compare netmasks: `ip -4 addr show %s` here against the same on one of those "+
			"devices. If both are deliberate, they should be separate VLANs rather than one shared segment",
			nz(o.Iface, "<iface>")),
	})
}

// analyzeSharedMAC reports one device answering for several addresses. This is
// frequently legitimate — a router doing proxy ARP, a multi-homed host, a
// firewall — so it is never more than a note, but it is worth seeing when you
// are staring at an address that behaves strangely.
func analyzeSharedMAC(last Sample, r *Report) {
	byMAC := map[string][]string{}
	for _, n := range last.Neighbors {
		if !n.Complete() || n.MAC == "" {
			continue
		}
		byMAC[n.MAC] = append(byMAC[n.MAC], n.IP)
	}
	for mac, ips := range byMAC {
		if len(ips) < 2 {
			continue
		}
		sort.Strings(ips)
		r.Findings = append(r.Findings, Finding{
			Severity: Info, Kind: "shared-mac", Subject: mac,
			Title:    fmt.Sprintf("one device (%s) answers for %d addresses", mac, len(ips)),
			Detail:   "usually legitimate — a router doing proxy ARP, a multi-homed host, or a firewall. Worth knowing when one of those addresses is behaving oddly.",
			Evidence: strings.Join(ips, ", "),
			Remedy:   "no action if this is a router or a multi-homed host; if it isn't, find out what is answering for addresses it doesn't own",
		})
	}
}

// mergeNeighbors collapses every sample into one table, keeping the most recent
// entry for each address-and-interface pair.
func mergeNeighbors(samples []Sample) []scan.Neighbor {
	type where struct{ ip, dev string }
	latest := map[where]scan.Neighbor{}
	var order []where
	for _, s := range samples {
		for _, n := range s.Neighbors {
			k := where{n.IP, n.Device}
			if _, seen := latest[k]; !seen {
				order = append(order, k)
			}
			latest[k] = n
		}
	}
	out := make([]scan.Neighbor, 0, len(order))
	for _, k := range order {
		out = append(out, latest[k])
	}
	return out
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func firstVirtual(macs []string) string {
	for _, m := range macs {
		if k := virtualKind(m); k != "" {
			return k
		}
	}
	return ""
}

func nz(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// Worst returns the highest severity present.
func (r *Report) Worst() (Severity, bool) {
	if len(r.Findings) == 0 {
		return Info, false
	}
	return r.Findings[0].Severity, true
}

// withVendor appends who made the device, when the registry knows: "the other
// device is a Raspberry Pi" usually says which one to go and look at.
func withVendor(mac string) string {
	if v := oui.Vendor(mac); v != "" {
		return mac + " (" + v + ")"
	}
	return mac
}

func withVendors(macs []string) []string {
	out := make([]string, len(macs))
	for i, m := range macs {
		out[i] = withVendor(m)
	}
	return out
}
