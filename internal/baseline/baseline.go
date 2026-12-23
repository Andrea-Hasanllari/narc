// Package baseline records what a machine's network posture looked like when
// it was known good, and reports how it differs now.
//
// This is the check that beats a human expert outright, and it does so for a
// dull reason: nobody remembers what a switch's port list looked like eight
// months ago, and narc can. An industrial network is the ideal case because it
// is **static** — the same forty devices, the same open ports, the same
// certificates, every day for years. On a network like that, anything new is
// either the fault or the cause of it.
//
// The right moment to capture a baseline is the day the line is signed off and
// working, which makes it a commissioning step rather than a feature somebody
// remembers to run during an outage.
//
// # What counts as drift
//
// The hard part is not diffing, it is deciding what a difference *means*. Two
// rules, both inherited from decisions already made elsewhere in narc:
//
//   - **Reachability is never drift.** A host that missed a ping is not a
//     change; it is a host that missed a ping. `snapshot.Diff` already draws
//     that line for swept hosts (identity or exposure, never a flap), and this
//     package reuses it rather than growing a second, drifting definition.
//   - **Exposure changes are the highest-value signal.** A port that is
//     listening now and wasn't at commissioning is the single most useful thing
//     this package can tell a plant — it is how unmanaged software, a
//     re-imaged HMI, or a technician's laptop announces itself.
//
// Counters are treated differently from state. A baseline stores lifetime error
// totals so drift can answer "how many CRC errors has this port accumulated
// since commissioning?" — a question `narc nic` structurally cannot answer,
// because it only ever compares two samples seconds apart.
package baseline

import (
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/nic"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/snapshot"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// Schema identifies the on-disk format.
const Schema = "narc.baseline/v1"

// LinkFacts is one interface as it was when the baseline was taken. Volatile
// counters are stored as lifetime totals on purpose: their *growth* since the
// baseline is the interesting quantity.
type LinkFacts struct {
	Name        string `json:"name"`
	MAC         string `json:"mac,omitempty"`
	MTU         int    `json:"mtu"`
	Speed       int    `json:"speed_mbps,omitempty"`
	SpeedKnown  bool   `json:"speed_known"`
	Duplex      string `json:"duplex,omitempty"`
	DuplexKnown bool   `json:"duplex_known"`
	AdminUp     bool   `json:"admin_up"`
	Carrier     bool   `json:"carrier"`

	WireErrors     uint64 `json:"wire_errors"`
	HostDrops      uint64 `json:"host_drops"`
	CarrierChanges uint64 `json:"carrier_changes"`
}

// Listener is one thing this host was accepting connections on. This is the
// exposure surface, and it is the part of a baseline that earns its keep.
type Listener struct {
	Proto   string `json:"proto"`
	Addr    string `json:"addr"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	Unit    string `json:"unit,omitempty"`
}

// key identifies a listener across time. The address is deliberately included:
// a service that moves from 127.0.0.1 to 0.0.0.0 has not "stayed the same", it
// has just been exposed to the whole network, and that is exactly the change
// this package exists to catch.
func (l Listener) key() string { return fmt.Sprintf("%s/%s:%d", l.Proto, l.Addr, l.Port) }

// Sweep is an optional subnet inventory. It is optional because sweeping sends
// packets, and on a production or OT segment that is not narc's call to make
// unasked — the operator names the CIDR.
type Sweep struct {
	CIDR  string      `json:"cidr"`
	Hosts []scan.Host `json:"hosts"`
}

// Baseline is the whole recorded posture.
type Baseline struct {
	Schema      string          `json:"schema"`
	Name        string          `json:"name"`
	Note        string          `json:"note,omitempty"`
	Host        string          `json:"host,omitempty"`
	NarcVersion string          `json:"narc_version,omitempty"`
	Captured    time.Time       `json:"captured"`
	Location    doctor.Location `json:"location"`
	Links       []LinkFacts     `json:"links"`
	Listeners   []Listener      `json:"listeners"`
	Sweep       *Sweep          `json:"sweep,omitempty"`
	// Source names where this posture came from when it wasn't this machine —
	// an SSH target. Empty means locally collected.
	Source string `json:"source,omitempty"`
	// Limits are the things the collection could not establish. A remote
	// posture has fewer facts than a local one (no pid, no systemd unit), and
	// that has to travel with the data rather than be rediscovered by whoever
	// compares it later.
	Limits []string `json:"limits"`
	// Unread names the parts of the posture that could not be read at all, each
	// with its reason in Limits. A comparison leaves them out: an unreadable
	// table is not a machine whose services all stopped.
	Unread []string `json:"unread"`
}

// Names in Baseline.Unread. The listener tables go by their protocol: tcp, tcp6,
// udp, udp6.
const (
	PartLinks     = "links"
	PartRoute     = "route"
	PartResolvers = "resolvers"
)

// Kind classifies a difference.
type Kind string

const (
	Appeared Kind = "appeared"
	Vanished Kind = "vanished"
	Changed  Kind = "changed"
	Grown    Kind = "grown" // a counter accumulated since the baseline
)

// Change is one difference from the baseline, with the reason it matters.
type Change struct {
	Kind    Kind   `json:"kind"`
	Area    string `json:"area"` // network | link | listener | host
	Subject string `json:"subject"`
	Detail  string `json:"detail"`
	// Why says what this difference implies, for a reader who knows the
	// network but not narc. Empty when the difference speaks for itself.
	Why string `json:"why,omitempty"`
}

// Report is the result of comparing now against a baseline.
type Report struct {
	Baseline string `json:"baseline"`
	// Against is the other baseline's name in a peer comparison; empty when
	// comparing a machine against its own past.
	Against string    `json:"against,omitempty"`
	Mode    string    `json:"mode"`
	Since   time.Time `json:"since"`
	Age     string    `json:"age"`
	Changes []Change  `json:"changes"`
	// Unchecked lists comparisons narc could not make, so a short list of
	// changes never reads as "nothing drifted" when it means "narc only looked
	// at half of it".
	Unchecked []string `json:"unchecked"`
}

// Capture reads the current posture into a Baseline. The sweep is only included
// when hosts is non-nil; the caller decides whether sending packets is
// acceptable here.
func Capture(name, note, host, version string, links []nic.Link, listeners []conns.Socket,
	sweepCIDR string, hosts []scan.Host) *Baseline {

	b := &Baseline{
		Schema: Schema, Name: name, Note: note, Host: host,
		NarcVersion: version, Captured: time.Now(),
		Location: doctor.Locate(),
	}
	for _, l := range links {
		b.Links = append(b.Links, LinkFacts{
			Name: l.Name, MAC: l.MAC, MTU: l.MTU,
			Speed: l.Speed, SpeedKnown: l.SpeedKnown,
			Duplex: l.Duplex, DuplexKnown: l.DuplexKnown,
			AdminUp: l.AdminUp, Carrier: l.Carrier,
			WireErrors:     l.Stats.RxCRCErrors + l.Stats.RxFrameErrors + l.Stats.RxLengthErrors,
			HostDrops:      l.Stats.RxDropped + l.Stats.RxFIFO + l.Stats.RxMissed + l.Stats.RxOver,
			CarrierChanges: l.CarrierChanges,
		})
	}
	for _, s := range listeners {
		if s.State != "LISTEN" && s.State != "UNCONN" {
			continue
		}
		b.Listeners = append(b.Listeners, Listener{
			Proto: s.Proto, Addr: s.LocalAddr, Port: s.LocalPort,
			Process: s.Process, Unit: s.Unit,
		})
	}
	sort.Slice(b.Links, func(i, j int) bool { return b.Links[i].Name < b.Links[j].Name })
	sort.Slice(b.Listeners, func(i, j int) bool { return b.Listeners[i].key() < b.Listeners[j].key() })

	if hosts != nil {
		b.Sweep = &Sweep{CIDR: sweepCIDR, Hosts: hosts}
	}
	return b
}

// Mode says what kind of comparison this is, because the same difference means
// different things depending on what is being compared.
type Mode int

const (
	// Temporal compares one machine against its own past. Everything that
	// differs is drift, because nothing legitimately changes on a static host.
	Temporal Mode = iota
	// Peer compares two different machines. Two boxes are *supposed* to have
	// different MAC addresses and different error counts, and reporting those
	// as differences would bury the ones that matter — a missing service, an
	// extra listener, a link negotiated differently.
	Peer
)

// Compare diffs the current posture against the baseline. hosts may be nil when
// no sweep was run now; that is recorded as unchecked rather than reported as
// every host having vanished.
func (b *Baseline) Compare(links []nic.Link, listeners []conns.Socket, hosts []scan.Host) *Report {
	return b.CompareCaptured(Capture(b.Name, "", b.Host, "", links, listeners, "", hosts))
}

// CompareCaptured is Compare for a posture that knows what it could not read.
func (b *Baseline) CompareCaptured(now *Baseline) *Report {
	return b.compare(now, Temporal)
}

// ComparePeer diffs two captured postures as two *machines* rather than as one
// machine over time.
func (b *Baseline) ComparePeer(other *Baseline) *Report {
	return b.compare(other, Peer)
}

func (b *Baseline) compare(now *Baseline, mode Mode) *Report {
	r := &Report{
		Baseline: b.Name, Since: b.Captured, Mode: modeName(mode),
		Age: humanAge(time.Since(b.Captured)),
	}
	if mode == Peer {
		r.Against = now.Name
	}
	for _, side := range []*Baseline{b, now} {
		who := ""
		if mode == Peer {
			who = side.Name + ": "
		}
		for _, l := range side.Limits {
			r.Unchecked = append(r.Unchecked, who+l)
		}
	}
	unread := append(slices.Clone(b.Unread), now.Unread...)
	b.compareLocation(now, r, mode, unread)
	if !slices.Contains(unread, PartLinks) {
		b.compareLinks(now, r, mode)
	}
	b.compareListeners(now, r, mode, unread)
	b.compareSweep(now, r)

	sort.SliceStable(r.Changes, func(i, j int) bool {
		if r.Changes[i].Area != r.Changes[j].Area {
			return areaRank(r.Changes[i].Area) < areaRank(r.Changes[j].Area)
		}
		return r.Changes[i].Subject < r.Changes[j].Subject
	})
	return r
}

// areaRank orders the output so exposure comes first. A new listening port is
// the thing a reader most needs to see, and burying it under a link-speed note
// would waste the one screen this command gets.
func areaRank(a string) int {
	switch a {
	case "listener":
		return 0
	case "host":
		return 1
	case "network":
		return 2
	default:
		return 3
	}
}

func modeName(m Mode) string {
	if m == Peer {
		return "peer"
	}
	return "temporal"
}

func (b *Baseline) compareLocation(now *Baseline, r *Report, mode Mode, unread []string) {
	if !slices.Contains(unread, PartRoute) && b.Location.Gateway != now.Location.Gateway {
		why := "this machine is routing through something else than it was — a replaced router, a second DHCP server, or a moved cable"
		if mode == Peer {
			why = "these two machines route through different gateways; if they are meant to be on the same segment, one of them is wrong"
		}
		r.Changes = append(r.Changes, Change{
			Kind: Changed, Area: "network", Subject: "default gateway", Why: why,
			Detail: fmt.Sprintf("%s → %s", nz(b.Location.Gateway), nz(now.Location.Gateway)),
		})
	}
	// A host read over SSH has no subnet to compare: no file there holds it.
	noSubnet := (b.Source != "" && b.Location.Subnet == "") || (now.Source != "" && now.Location.Subnet == "")
	if !noSubnet && b.Location.Subnet != now.Location.Subnet {
		r.Changes = append(r.Changes, Change{
			Kind: Changed, Area: "network", Subject: "subnet",
			Detail: fmt.Sprintf("%s → %s", nz(b.Location.Subnet), nz(now.Location.Subnet)),
			Why:    "the machine is on a different network than when the baseline was taken, or its address was reconfigured",
		})
	}
	if !slices.Contains(unread, PartResolvers) && !sameSet(b.Location.Resolvers, now.Location.Resolvers) {
		r.Changes = append(r.Changes, Change{
			Kind: Changed, Area: "network", Subject: "DNS resolvers",
			Detail: fmt.Sprintf("%v → %v", b.Location.Resolvers, now.Location.Resolvers),
			Why:    "name resolution is being answered by something else — check DHCP and /etc/resolv.conf",
		})
	}
}

func (b *Baseline) compareLinks(now *Baseline, r *Report, mode Mode) {
	was := map[string]LinkFacts{}
	for _, l := range b.Links {
		was[l.Name] = l
	}
	is := map[string]LinkFacts{}
	for _, l := range now.Links {
		is[l.Name] = l
	}

	for name, cur := range is {
		old, existed := was[name]
		if !existed {
			r.Changes = append(r.Changes, Change{
				Kind: Appeared, Area: "link", Subject: name,
				Detail: "interface did not exist at baseline",
				Why:    "new hardware, a new virtual interface, or a renamed device",
			})
			continue
		}
		// Two machines are supposed to have different MACs and different error
		// totals. Reporting those would bury every difference that matters.
		if mode == Temporal && old.MAC != cur.MAC && old.MAC != "" && cur.MAC != "" {
			r.Changes = append(r.Changes, Change{
				Kind: Changed, Area: "link", Subject: name,
				Detail: fmt.Sprintf("MAC %s → %s", old.MAC, cur.MAC),
				Why:    "the hardware behind this interface name is not the same card — a replaced NIC, or a renamed device",
			})
		}
		if old.SpeedKnown && cur.SpeedKnown && old.Speed != cur.Speed {
			why := "the link renegotiated"
			if cur.Speed < old.Speed {
				why = "the link negotiated slower than at baseline — 1000BASE-T falls back to 100 Mb/s when a cable pair breaks, so suspect the cable before the configuration"
			}
			r.Changes = append(r.Changes, Change{
				Kind: Changed, Area: "link", Subject: name,
				Detail: fmt.Sprintf("speed %d → %d Mb/s", old.Speed, cur.Speed), Why: why,
			})
		}
		if old.DuplexKnown && cur.DuplexKnown && old.Duplex != cur.Duplex {
			r.Changes = append(r.Changes, Change{
				Kind: Changed, Area: "link", Subject: name,
				Detail: fmt.Sprintf("duplex %s → %s", old.Duplex, cur.Duplex),
				Why:    "a duplex change on a switched port is almost always accidental, and half-duplex collapses under load",
			})
		}
		if old.MTU != cur.MTU {
			r.Changes = append(r.Changes, Change{
				Kind: Changed, Area: "link", Subject: name,
				Detail: fmt.Sprintf("MTU %d → %d", old.MTU, cur.MTU),
				Why:    "an MTU change silently breaks large packets on paths that don't signal it",
			})
		}
		// Counter growth. This is the question narc nic cannot answer: it only
		// ever sees two samples seconds apart, so a cable that has been failing
		// slowly for months is invisible to it and obvious here.
		if g := cur.WireErrors - old.WireErrors; mode == Temporal && cur.WireErrors > old.WireErrors {
			r.Changes = append(r.Changes, Change{
				Kind: Grown, Area: "link", Subject: name,
				Detail: fmt.Sprintf("%d damaged frames since the baseline (%s)", g, r.Age),
				Why:    "frames have been arriving corrupted since commissioning — a cable, connector or transceiver has been degrading, not failing suddenly",
			})
		}
		if g := cur.CarrierChanges - old.CarrierChanges; mode == Temporal && cur.CarrierChanges > old.CarrierChanges {
			r.Changes = append(r.Changes, Change{
				Kind: Grown, Area: "link", Subject: name,
				Detail: fmt.Sprintf("link went down and up %s since the baseline", words.Count(int(g), "time")),
				Why:    "every transition drops the sessions through this port; if it correlates with machinery, suspect vibration or EMI",
			})
		}
	}
	for name := range was {
		if _, ok := is[name]; !ok {
			r.Changes = append(r.Changes, Change{
				Kind: Vanished, Area: "link", Subject: name,
				Detail: "interface present at baseline is gone",
				Why:    "removed hardware, a failed card, or a renamed device",
			})
		}
	}
}

func (b *Baseline) compareListeners(now *Baseline, r *Report, mode Mode, unread []string) {
	// The comparison is identical in both modes; only the explanation differs.
	// "wasn't there when this machine was signed off" is meaningless when the
	// two sides are two different machines.
	appearedWhy := "something is accepting connections that wasn't when this machine was signed off — new software, a re-imaged device, or something nobody approved"
	vanishedWhy := "a service that was running when this machine was signed off has stopped"
	ownerWhy := "the port is the same but a different program is answering on it"
	if mode == Peer {
		appearedWhy = "this service runs on the second machine and not the first — an extra install, or a difference in configuration"
		vanishedWhy = "this service runs on the first machine and not the second. If they are meant to be identical, this is the likeliest thing to explain the difference in behaviour"
		ownerWhy = "both machines listen on this port, but a different program answers on each"
	}
	was := map[string]Listener{}
	for _, l := range b.Listeners {
		if !slices.Contains(unread, l.Proto) {
			was[l.key()] = l
		}
	}
	is := map[string]Listener{}
	for _, l := range now.Listeners {
		if !slices.Contains(unread, l.Proto) {
			is[l.key()] = l
		}
	}

	for k, cur := range is {
		old, existed := was[k]
		if !existed {
			r.Changes = append(r.Changes, Change{
				Kind: Appeared, Area: "listener", Subject: cur.describe(),
				Detail: "not listening at baseline",
				Why:    appearedWhy,
			})
			continue
		}
		// Same socket, different owner. On a static network this is a
		// re-installed or replaced service, and it is worth a line.
		if owner(old) != owner(cur) && owner(old) != "" && owner(cur) != "" {
			r.Changes = append(r.Changes, Change{
				Kind: Changed, Area: "listener", Subject: cur.describe(),
				Detail: fmt.Sprintf("owner %s → %s", owner(old), owner(cur)),
				Why:    ownerWhy,
			})
		}
	}
	for k, old := range was {
		if _, ok := is[k]; !ok {
			r.Changes = append(r.Changes, Change{
				Kind: Vanished, Area: "listener", Subject: old.describe(),
				Detail: "was listening at baseline, is not now",
				Why:    vanishedWhy,
			})
		}
	}
}

// compareSweep reuses snapshot.Diff so drift and `narc diff` cannot disagree
// about what a changed host is. Duplicating that logic here is how the two
// would slowly grow apart.
func (b *Baseline) compareSweep(now *Baseline, r *Report) {
	switch {
	case b.Sweep == nil && now.Sweep == nil:
		return
	case b.Sweep == nil:
		r.Unchecked = append(r.Unchecked,
			"the baseline has no subnet inventory, so hosts appearing or vanishing cannot be detected — re-take it with --sweep <CIDR>")
		return
	case now.Sweep == nil:
		r.Unchecked = append(r.Unchecked,
			"no sweep was run now, so the baseline's "+words.Count(len(b.Sweep.Hosts), "recorded host")+
				" went uncompared — re-run with --sweep "+b.Sweep.CIDR)
		return
	}

	prev := &snapshot.Snapshot{CIDR: b.Sweep.CIDR, Time: b.Captured, Hosts: b.Sweep.Hosts}
	for ip, ch := range snapshot.Diff(prev, now.Sweep.Hosts) {
		switch ch {
		case snapshot.New:
			r.Changes = append(r.Changes, Change{
				Kind: Appeared, Area: "host", Subject: ip,
				Detail: "not present at baseline",
				Why:    "a device is on this network that wasn't when it was signed off",
			})
		case snapshot.Gone:
			r.Changes = append(r.Changes, Change{
				Kind: Vanished, Area: "host", Subject: ip,
				Detail: "present at baseline, not answering now",
				Why:    "a device that was part of this network is no longer reachable",
			})
		case snapshot.Changed:
			var cur scan.Host
			for _, h := range now.Sweep.Hosts {
				if h.IP == ip {
					cur = h
					break
				}
			}
			r.Changes = append(r.Changes, Change{
				Kind: Changed, Area: "host", Subject: ip,
				Detail: joinOr(snapshot.HostDiff(prev, ip, cur), "identity or exposure differs"),
				Why:    "same address, different device or different open ports",
			})
		}
	}
}

func (l Listener) describe() string {
	s := fmt.Sprintf("%s %s:%d", l.Proto, l.Addr, l.Port)
	if o := owner(l); o != "" {
		s += " (" + o + ")"
	}
	return s
}

func owner(l Listener) string {
	if l.Unit != "" {
		return l.Unit
	}
	return l.Process
}

func nz(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func joinOr(parts []string, fallback string) string {
	if len(parts) == 0 {
		return fallback
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += "; " + p
	}
	return out
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// humanAge renders how old a baseline is in the units a reader thinks in. An
// exact duration ("4321h2m5.1s") is technically better and practically useless.
func humanAge(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return words.Count(int(d.Minutes()), "minute") + " ago"
	case d < 48*time.Hour:
		return words.Count(int(d.Hours()), "hour") + " ago"
	default:
		return words.Count(int(d.Hours()/24), "day") + " ago"
	}
}
