// Package nic reads the interface counters that sit *below* every other layer
// narc inspects, and names the physical faults they imply.
//
// It exists because of a gap in `narc why`. That command walks
// DNS → L3 → L4 → TLS → APP → DEP and blames the first broken layer — but its
// first layer is DNS. Everything under the IP stack is invisible to the rest of
// narc, so a crushed cable, a corroded connector, a run of unshielded copper
// beside a motor drive, or a port that negotiated half-duplex all report as
// *healthy at every layer narc looks at*, and narc then blames something
// upstream. In an industrial setting that is where the fault usually is.
//
// Two design rules carry most of the value here:
//
//  1. **Judge slopes, not totals.** 4 million CRC errors accumulated over 400
//     days is noise; 200 in the last ten seconds is the fault. Raw lifetime
//     counters produce alarms nobody can act on, and worse, they keep firing
//     after the cable has been replaced. narc samples twice and judges the
//     delta — the totals are reported as context, never as the finding.
//
//  2. **Corroborate before escalating.** Half-duplex on its own is a
//     configuration someone may have chosen. Half-duplex *with late collisions*
//     is a mismatch, because a late collision is by definition a collision
//     detected after the slot time — the wire telling you the two ends disagree.
//     narc warns on the first and calls the second broken.
//
// Layering: like scan, path and conns, this is a probe package. It returns
// measurements plus plain-string diagnosis and its own Severity; it never builds
// doctor.Findings, so doctor can consume it without an import cycle.
//
// The remedies here are unusually concrete — replace the cable, reseat the SFP,
// force the port speed, move the run away from the drive — which is exactly the
// kind of fix line narc exists to print. They are also Linux/Ethernet specific
// in the same way the socket catalog is; see PORTING.md.
package nic

import (
	"fmt"
	"io/fs"
	"slices"
	"sort"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// Severity mirrors doctor's three levels without importing it. The mapping is
// one-to-one and cmd/doctor does the translation.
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

// Counters is the subset of /sys/class/net/<if>/statistics that says something
// about physical health. Byte and packet counts are here only to compute error
// *rates* — an error count means little without the traffic it happened in.
type Counters struct {
	RxPackets uint64 `json:"rx_packets"`
	TxPackets uint64 `json:"tx_packets"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`

	// Wire errors: the frame arrived damaged. These indict the cable, the
	// connector, the SFP, or the electrical environment.
	RxCRCErrors    uint64 `json:"rx_crc_errors"`
	RxFrameErrors  uint64 `json:"rx_frame_errors"`
	RxLengthErrors uint64 `json:"rx_length_errors"`

	// Host-side loss: the frame was fine, this machine couldn't keep it. Ring
	// buffer too small, or the CPU didn't drain it in time. Completely
	// different remedy from a wire error, which is why they are separate.
	RxDropped uint64 `json:"rx_dropped"`
	RxFIFO    uint64 `json:"rx_fifo_errors"`
	RxMissed  uint64 `json:"rx_missed_errors"`
	RxOver    uint64 `json:"rx_over_errors"`
	RxNoHand  uint64 `json:"rx_nohandler"`

	// Transmit-side trouble, including the duplex-mismatch tell.
	TxDropped   uint64 `json:"tx_dropped"`
	TxFIFO      uint64 `json:"tx_fifo_errors"`
	TxCarrier   uint64 `json:"tx_carrier_errors"`
	TxAborted   uint64 `json:"tx_aborted_errors"`
	TxHeartbeat uint64 `json:"tx_heartbeat_errors"`
	// TxWindow is tx_window_errors, which the kernel increments for a **late
	// collision** — a collision detected after the 512-bit slot time. On a
	// correctly negotiated link that cannot happen. It is the single most
	// specific duplex-mismatch signal available without touching the switch.
	TxWindow   uint64 `json:"tx_window_errors"`
	Collisions uint64 `json:"collisions"`

	RxErrors uint64 `json:"rx_errors"`
	TxErrors uint64 `json:"tx_errors"`
}

// Link is one interface at one instant.
type Link struct {
	Name  string `json:"name"`
	MAC   string `json:"mac,omitempty"`
	MTU   int    `json:"mtu"`
	Flags uint64 `json:"-"`

	// OperState is the kernel's RFC 2863 view; Carrier is layer 1 alone.
	OperState string `json:"oper_state"`
	Carrier   bool   `json:"carrier"`
	// AdminUp is IFF_UP: someone asked for this interface to work. An admin-up
	// interface with no carrier is a statement about a cable; an admin-down one
	// is nobody's problem.
	AdminUp bool `json:"admin_up"`
	// CarrierChanges counts every up/down transition since boot.
	CarrierChanges uint64 `json:"carrier_changes"`

	// Speed in Mb/s and Duplex as the kernel reports them. Both are frequently
	// unknown and that is not an error: a down Ethernet port reads speed -1 and
	// duplex "unknown", and a wireless interface refuses the read entirely.
	// SpeedKnown/DuplexKnown exist so "unknown" is never judged as a fault.
	Speed       int    `json:"speed_mbps,omitempty"`
	SpeedKnown  bool   `json:"-"`
	Duplex      string `json:"duplex,omitempty"`
	DuplexKnown bool   `json:"-"`

	// virtual: the kernel made it (a bridge, a veth, a bond), so there is no
	// cable or port to blame for what happens to it.
	virtual bool

	Wireless bool     `json:"wireless,omitempty"`
	Stats    Counters `json:"stats"`
}

// Sample is every interface read at one instant.
type Sample struct {
	At    time.Time
	Links []Link
}

// Delta is the change in one interface's counters between two samples, which is
// what the judgement actually runs on.
type Delta struct {
	Name     string        `json:"name"`
	Over     time.Duration `json:"over_ns"`
	Counters Counters      `json:"counters"`
	// CarrierChanges during the window: the link flapped while narc watched.
	CarrierChanges uint64 `json:"carrier_changes"`
}

// Finding is one physical-layer problem and what to do about it. As in doctor,
// a finding cannot exist without a remedy.
type Finding struct {
	Severity Severity `json:"severity"`
	Iface    string   `json:"iface"`
	Kind     string   `json:"kind"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail,omitempty"`
	// Evidence is the raw numbers the conclusion rests on. Stating it is what
	// lets a reader disagree with narc, which they sometimes should.
	Evidence string `json:"evidence,omitempty"`
	Remedy   string `json:"remedy"`
}

// Report is one nic run.
type Report struct {
	Host        string        `json:"host,omitempty"`
	CollectedAt time.Time     `json:"collected_at"`
	Interval    time.Duration `json:"interval_ns"`
	Links       []Link        `json:"links"`
	Deltas      []Delta       `json:"deltas"`
	Findings    []Finding     `json:"findings"`
	Skipped     []string      `json:"skipped"`
}

// Options tunes collection and the thresholds.
type Options struct {
	// Interval between the two samples. Zero means take one sample and report
	// lifetime totals only — honest, but much weaker, because a counter that
	// stopped moving a year ago looks identical to one moving now.
	Interval time.Duration
	// All includes interfaces narc would otherwise skip (loopback, and the
	// admin-down ports that are simply unused).
	All bool
	// Root is the sysfs directory to read. Overridable so the reader and the
	// judgement can be tested against a constructed tree instead of only
	// against whatever hardware happens to be in this machine.
	Root string
	// FS overrides Root entirely, and is how a host collected over SSH is read:
	// the same collector, pointed at a map of files instead of at sysfs. When
	// nil, Root is opened with os.DirFS.
	FS fs.FS

	// DefaultIfaces are the interfaces with a default route, which is what makes
	// a lost link an outage. nil means the caller doesn't know; empty means that
	// there is none.
	DefaultIfaces []string

	// CriticalErrorRate: wire errors per received frame at or above this is
	// broken rather than degraded. A healthy Ethernet link runs around 1e-12;
	// 1e-5 is already four orders of magnitude worse than a marginal cable, so
	// this is deliberately far out on the safe side of a false CRITICAL.
	CriticalErrorRate float64
	// MinErrorsForCritical stops a nearly idle link from being called broken on
	// the strength of one or two frames. Ten errors in a window is a pattern;
	// one is an event.
	MinErrorsForCritical uint64
}

// DefaultOptions returns field-sane settings.
func DefaultOptions() Options {
	return Options{
		Interval:             2 * time.Second,
		Root:                 defaultRoot,
		CriticalErrorRate:    1e-5,
		MinErrorsForCritical: 10,
	}
}

// wireErrors totals the counters that mean "a frame arrived damaged".
func (c Counters) wireErrors() uint64 {
	return c.RxCRCErrors + c.RxFrameErrors + c.RxLengthErrors
}

// ringDrops totals the counters that mean "the frame was fine, and there was no
// room for it".
func (c Counters) ringDrops() uint64 { return c.RxFIFO + c.RxMissed + c.RxOver }

// unclaimed totals the counters that a healthy host raises too: the kernel adds
// every frame that nothing here listens for to rx_dropped (LLDP from a switch,
// a VLAN that is not set up), and those on a bond's standby port to
// rx_nohandler.
func (c Counters) unclaimed() uint64 { return c.RxDropped + c.RxNoHand }

// sub returns b-a per counter, saturating at zero. Counters can go *backwards*
// when a driver is reloaded or a counter wraps, and a wrapped subtraction would
// synthesise billions of CRC errors out of nothing — the exact false CRITICAL
// this package must never produce.
func sub(a, b Counters) Counters {
	d := func(x, y uint64) uint64 {
		if y < x {
			return 0
		}
		return y - x
	}
	return Counters{
		RxPackets: d(a.RxPackets, b.RxPackets), TxPackets: d(a.TxPackets, b.TxPackets),
		RxBytes: d(a.RxBytes, b.RxBytes), TxBytes: d(a.TxBytes, b.TxBytes),
		RxCRCErrors: d(a.RxCRCErrors, b.RxCRCErrors), RxFrameErrors: d(a.RxFrameErrors, b.RxFrameErrors),
		RxLengthErrors: d(a.RxLengthErrors, b.RxLengthErrors),
		RxDropped:      d(a.RxDropped, b.RxDropped), RxFIFO: d(a.RxFIFO, b.RxFIFO),
		RxMissed: d(a.RxMissed, b.RxMissed), RxOver: d(a.RxOver, b.RxOver),
		RxNoHand:  d(a.RxNoHand, b.RxNoHand),
		TxDropped: d(a.TxDropped, b.TxDropped), TxFIFO: d(a.TxFIFO, b.TxFIFO),
		TxCarrier: d(a.TxCarrier, b.TxCarrier), TxAborted: d(a.TxAborted, b.TxAborted),
		TxHeartbeat: d(a.TxHeartbeat, b.TxHeartbeat), TxWindow: d(a.TxWindow, b.TxWindow),
		Collisions: d(a.Collisions, b.Collisions),
		RxErrors:   d(a.RxErrors, b.RxErrors), TxErrors: d(a.TxErrors, b.TxErrors),
	}
}

// Diff pairs two samples by interface name. An interface present in only one of
// them is dropped rather than guessed at: it appeared or vanished mid-run, and
// no delta over it would mean anything.
func Diff(first, second Sample) []Delta {
	prev := map[string]Link{}
	for _, l := range first.Links {
		prev[l.Name] = l
	}
	over := second.At.Sub(first.At)

	var out []Delta
	for _, l := range second.Links {
		p, ok := prev[l.Name]
		if !ok {
			continue
		}
		cc := uint64(0)
		if l.CarrierChanges > p.CarrierChanges {
			cc = l.CarrierChanges - p.CarrierChanges
		}
		out = append(out, Delta{
			Name: l.Name, Over: over,
			Counters:       sub(p.Stats, l.Stats),
			CarrierChanges: cc,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// rate returns errors per frame seen, where "frames seen" includes the damaged
// ones — a frame that failed CRC never became an rx_packet, so dividing by
// rx_packets alone understates the rate exactly when it matters most.
func rate(errors, packets uint64) float64 {
	total := packets + errors
	if total == 0 {
		return 0
	}
	return float64(errors) / float64(total)
}

// Analyze turns links and deltas into findings. Ordering is by severity, then
// interface, so the worst thing on the machine is the first line printed.
func (r *Report) Analyze(o Options) {
	byName := map[string]Link{}
	for _, l := range r.Links {
		byName[l.Name] = l
	}

	for _, d := range r.Deltas {
		l := byName[d.Name]
		r.judgeWireErrors(l, d, o)
		r.judgeDuplex(l, d)
		r.judgeHostDrops(l, d)
		r.judgeFlap(l, d)
	}
	// Link state and negotiated speed are judged from the sample, not the
	// delta: they are conditions, not rates.
	for _, l := range r.Links {
		r.judgeLinkState(l, o)
		r.judgeSpeed(l)
	}

	sort.SliceStable(r.Findings, func(i, j int) bool {
		if r.Findings[i].Severity != r.Findings[j].Severity {
			return r.Findings[i].Severity > r.Findings[j].Severity
		}
		return r.Findings[i].Iface < r.Findings[j].Iface
	})
}

func (r *Report) add(f Finding) { r.Findings = append(r.Findings, f) }

// judgeWireErrors is the finding this package was written for.
func (r *Report) judgeWireErrors(l Link, d Delta, o Options) {
	n := d.Counters.wireErrors()
	if n == 0 {
		return
	}
	er := rate(n, d.Counters.RxPackets)

	sev := Warning
	if n >= o.MinErrorsForCritical && er >= o.CriticalErrorRate {
		sev = Critical
	}

	// Name the dominant kind: CRC and frame errors point at slightly different
	// things, and a plant electrician can use the difference.
	kind := "damaged frames"
	switch {
	case d.Counters.RxCRCErrors >= d.Counters.RxFrameErrors && d.Counters.RxCRCErrors >= d.Counters.RxLengthErrors:
		kind = "CRC errors"
	case d.Counters.RxFrameErrors >= d.Counters.RxLengthErrors:
		kind = "frame-alignment errors"
	default:
		kind = "length errors"
	}

	lifetime := l.Stats.wireErrors()
	f := Finding{
		Severity: sev, Iface: l.Name, Kind: "wire-errors",
		Title: fmt.Sprintf("%s is receiving damaged frames — %d %s in %s",
			l.Name, n, kind, d.Over.Round(100*time.Millisecond)),
		Detail: "frames are arriving corrupted, which is a physical-layer fault: " +
			"the cable, a connector, the transceiver, or electrical interference on the run. " +
			"TCP retransmits around it, so the application sees latency and stalls rather than errors.",
		Evidence: fmt.Sprintf("crc=%d frame=%d length=%d over %s (%.2g of frames seen); %d since boot",
			d.Counters.RxCRCErrors, d.Counters.RxFrameErrors, d.Counters.RxLengthErrors,
			d.Over.Round(100*time.Millisecond), er, lifetime),
		Remedy: fmt.Sprintf("replace the patch cable on %s first — it is the cheapest test and the usual cause. "+
			"If errors persist: reseat or swap the transceiver, try a different switch port, and check whether "+
			"the run passes near a VFD, motor or contactor (re-route it or move to fibre)", l.Name),
	}
	r.add(f)
}

// judgeDuplex separates a choice from a fault. Half-duplex may be deliberate on
// old equipment; a late collision proves the two ends disagree, because it is a
// collision detected after the slot time in which collisions are possible.
func (r *Report) judgeDuplex(l Link, d Delta) {
	late := d.Counters.TxWindow
	half := l.DuplexKnown && l.Duplex == "half"

	switch {
	case late > 0:
		r.add(Finding{
			Severity: Critical, Iface: l.Name, Kind: "duplex-mismatch",
			Title: fmt.Sprintf("%s has a duplex mismatch — %s in %s",
				l.Name, words.Count(int(late), "late collision"), d.Over.Round(100*time.Millisecond)),
			Detail: "a late collision is a collision detected after the slot time, which cannot happen " +
				"on a correctly negotiated link. One end is running full-duplex and the other half. " +
				"The classic symptom is a link that works while idle and collapses under load.",
			Evidence: fmt.Sprintf("tx_window_errors=%d collisions=%d duplex=%s speed=%s",
				late, d.Counters.Collisions, duplexOrUnknown(l), speedOrUnknown(l)),
			Remedy: fmt.Sprintf("set both ends of %s the same way — autonegotiation on the switch port "+
				"*and* the host, or hard-code both to full duplex. Never hard-code one end only: that is "+
				"what produces this", l.Name),
		})
	case half && l.Carrier:
		r.add(Finding{
			Severity: Warning, Iface: l.Name, Kind: "half-duplex",
			Title:    fmt.Sprintf("%s negotiated half-duplex at %s", l.Name, speedOrUnknown(l)),
			Detail:   "half-duplex on a switched port is almost always an accident, and it halves throughput even when nothing else is wrong.",
			Evidence: fmt.Sprintf("duplex=half speed=%s late_collisions=0 (no mismatch proven)", speedOrUnknown(l)),
			Remedy: fmt.Sprintf("check the switch port for %s: re-enable autonegotiation on both ends, "+
				"or confirm this is deliberate for legacy equipment", l.Name),
		})
	}
}

// judgeHostDrops is deliberately a separate finding from wire errors. Same
// symptom, completely different fix, and conflating them sends someone to
// change a cable when the problem is a ring buffer.
func (r *Report) judgeHostDrops(l Link, d Delta) {
	over := d.Over.Round(100 * time.Millisecond)
	evidence := fmt.Sprintf("dropped=%d fifo=%d missed=%d over=%d nohandler=%d in %s",
		d.Counters.RxDropped, d.Counters.RxFIFO, d.Counters.RxMissed,
		d.Counters.RxOver, d.Counters.RxNoHand, over)
	n := d.Counters.ringDrops()
	if n == 0 {
		// Two causes, one counter, and the harmless one is the common one: a
		// note, and how to tell them apart (F122).
		if u := d.Counters.unclaimed(); u > 0 {
			r.add(Finding{
				Severity: Info, Iface: l.Name, Kind: "unclaimed-frames",
				Title: fmt.Sprintf("%s discarded %s in %s, with no sign of a full ring",
					l.Name, words.Count(int(u), "received frame"), over),
				Detail: "most often these are frames that nothing here listens for: a switch announcing itself (LLDP), " +
					"a VLAN that is not set up. The kernel counts frames it had no time for in the same place.",
				Evidence: evidence,
				Remedy: fmt.Sprintf("see what they are: tcpdump -nei %s not ip and not ip6 and not arp — if nothing shows, "+
					"see if the second column of /proc/net/softnet_stat grows: then the CPU can't keep up", l.Name),
			})
		}
		return
	}
	r.add(Finding{
		Severity: Warning, Iface: l.Name, Kind: "host-drops",
		Title: fmt.Sprintf("%s is dropping received frames on the host — %d in %s",
			l.Name, n, over),
		Detail: "the frames arrived intact and this machine failed to take them: the driver ring filled, " +
			"or nothing drained it in time. This is not a cabling fault.",
		Evidence: evidence,
		Remedy: fmt.Sprintf("grow the receive ring (ethtool -G %s rx <n>) and check what is starving the "+
			"CPU — a busy core, an interrupt pinned to it, or a capture process that can't keep up", l.Name),
	})
}

// judgeFlap reports a link that changed state while narc was watching. The
// lifetime count is context only: a machine up for a year has legitimately seen
// carrier changes, and alarming on that would fire everywhere. One change is
// not a flap: somebody plugged a cable in, or pulled one out.
func (r *Report) judgeFlap(l Link, d Delta) {
	if d.CarrierChanges == 0 {
		return
	}
	over := d.Over.Round(100 * time.Millisecond)
	f := Finding{
		Severity: Critical, Iface: l.Name, Kind: "link-flap",
		Title: fmt.Sprintf("%s link is flapping — it changed state %s in %s",
			l.Name, words.Count(int(d.CarrierChanges), "time"), over),
		Detail: "the link went down and up while narc watched, which is unlikely to be the only time. " +
			"Every flap resets the switch's MAC table entry and drops every session through it.",
		Evidence: fmt.Sprintf("carrier_changes +%d in %s (%d since boot), carrier now %v",
			d.CarrierChanges, over, l.CarrierChanges, l.Carrier),
		Remedy: fmt.Sprintf("check %s's cable and both connectors for damage or vibration, then the "+
			"transceiver, then the switch port. If it correlates with machinery starting, treat it as "+
			"an EMI or bonding problem, not a network one", l.Name),
	}
	switch {
	case d.CarrierChanges == 1:
		now := "lost its link"
		if l.Carrier {
			now = "got its link"
		}
		f.Severity, f.Kind = Info, "link-change"
		f.Title = fmt.Sprintf("%s %s while narc watched", l.Name, now)
		f.Detail = "one change is what plugging or unplugging a cable looks like."
		f.Remedy = fmt.Sprintf("nothing if that was you; otherwise watch it for longer: narc nic --interval 60s (%s)", l.Name)
	case l.virtual:
		f.Severity = Warning
		f.Detail = "a virtual interface has a link while something is attached to it, so whatever is attached keeps coming and going."
		f.Remedy = fmt.Sprintf("see what is attached: ip -d link show %s; then look for a container or VM that keeps restarting", l.Name)
	case l.Wireless:
		f.Detail = "the radio lost its access point and found it again while narc watched. Every time, the sessions through it stall or drop."
		f.Remedy = "check the signal and the access point: narc doctor judges both"
	}
	r.add(f)
}

// judgeLinkState turns "up with no cable" into a finding — but only when the
// interface has carried traffic before. An admin-up port that has never seen a
// frame is an unused port, which is the normal state of the spare NICs in most
// machines, and reporting those would bury the one that matters.
//
// A lost link is an outage when the host's way out goes through it. Otherwise
// two things look the same, a fault and a laptop that was undocked, and narc
// says both (F108).
func (r *Report) judgeLinkState(l Link, o Options) {
	if !l.AdminUp || l.Carrier {
		return
	}
	wayOut := slices.Contains(o.DefaultIfaces, l.Name)
	if l.Stats.RxPackets == 0 && !wayOut {
		r.add(Finding{
			Severity: Info, Iface: l.Name, Kind: "unused-port",
			Title:    fmt.Sprintf("%s is up with no link and has never carried traffic", l.Name),
			Detail:   "almost certainly an unused port rather than a fault.",
			Evidence: fmt.Sprintf("admin_up=true carrier=false rx_packets=0 oper=%s", l.OperState),
			Remedy:   fmt.Sprintf("no action unless %s is supposed to be connected; if it is, start with the cable", l.Name),
		})
		return
	}
	noWayOut := o.DefaultIfaces != nil && len(o.DefaultIfaces) == 0
	f := Finding{
		Severity: Warning, Iface: l.Name, Kind: "link-down",
		Title:  fmt.Sprintf("%s is up but has no link, and it had one before", l.Name),
		Detail: "the interface has carried traffic since boot, so this is a link that was lost rather than a port nobody uses.",
		Evidence: fmt.Sprintf("admin_up=true carrier=false oper=%s rx_packets=%d carrier_changes=%d default_route=%v",
			l.OperState, l.Stats.RxPackets, l.CarrierChanges, wayOut),
		Remedy: fmt.Sprintf("if you did not unplug it, follow the cable from %s: a damaged cable, a dead switch port, or "+
			"the device at the far end is powered off", l.Name),
	}
	if l.Stats.RxPackets == 0 { // started without its cable, with a static default route (F152)
		f.Title = fmt.Sprintf("%s is up but has no link, and has had none since it came up", l.Name)
		f.Detail = "it has never carried traffic, but it is no spare port."
	}
	switch {
	case l.virtual && wayOut:
		f.Severity = Critical
		f.Detail = "this host's default route goes through it, and nothing that is attached to it has a link."
		f.Remedy = fmt.Sprintf("see what should be attached and is down: ip -d link show %s; for a bridge or a bond also: ip link show master %s", l.Name, l.Name)
	case l.virtual:
		f.Severity = Info
		f.Detail = "normal for a virtual interface with nothing attached to it: a bridge whose containers are stopped, for example."
		f.Remedy = fmt.Sprintf("nothing, unless something should be attached: ip -d link show %s", l.Name)
	case l.Wireless && (wayOut || noWayOut):
		f.Severity = Critical
		f.Remedy = "the radio is not connected to an access point: nmcli device wifi list, then connect; narc doctor judges the signal"
	case l.Wireless:
		f.Severity = Info
		f.Detail = "the radio is on and not connected to an access point, and this host's traffic goes another way."
		f.Remedy = "nothing, unless this host should be on Wi-Fi"
	case wayOut:
		f.Severity = Critical
		f.Detail += " This host's default route goes through it."
	case noWayOut:
		f.Severity = Critical
		f.Detail += " This host has no default route left, which fits."
	}
	r.add(f)
}

// judgeSpeed reports a slow negotiation as a note, never worse. narc cannot
// know what the port is *supposed* to run at — 100 Mb/s is correct for a great
// deal of industrial equipment — so it states the fact and the most common
// cause and leaves the judgement to the reader. Guessing here would produce a
// false alarm on every legitimately-100M device in a plant.
func (r *Report) judgeSpeed(l Link) {
	if !l.SpeedKnown || !l.Carrier || l.Speed <= 0 || l.Speed >= 1000 {
		return
	}
	r.add(Finding{
		Severity: Info, Iface: l.Name, Kind: "link-speed",
		Title:    fmt.Sprintf("%s negotiated %d Mb/s", l.Name, l.Speed),
		Detail:   "correct for a lot of industrial equipment. But if this port should be gigabit, the usual cause is a cable fault: 1000BASE-T needs all four pairs and falls back to 100 Mb/s on two.",
		Evidence: fmt.Sprintf("speed=%d duplex=%s", l.Speed, duplexOrUnknown(l)),
		Remedy: fmt.Sprintf("if %s is meant to be gigabit, replace the cable and re-check — a downshift with "+
			"no errors is a broken pair, not a configuration problem", l.Name),
	})
}

func duplexOrUnknown(l Link) string {
	if l.DuplexKnown && l.Duplex != "" {
		return l.Duplex
	}
	return "unknown"
}

func speedOrUnknown(l Link) string {
	if l.SpeedKnown && l.Speed > 0 {
		return fmt.Sprintf("%d Mb/s", l.Speed)
	}
	return "unknown speed"
}

// Worst returns the highest severity in the report, and whether there was one.
func (r *Report) Worst() (Severity, bool) {
	if len(r.Findings) == 0 {
		return Info, false
	}
	return r.Findings[0].Severity, true
}
