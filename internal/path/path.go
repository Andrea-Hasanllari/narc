// Package path answers "what is between here and there, and is any of it
// lying?" — the hop list, the real path MTU, and whether the resolvers agree
// about where the target even is.
//
// It exists for one failure the rest of narc cannot see. A **PMTU blackhole** —
// a link with a smaller MTU whose ICMP "fragmentation needed" is filtered — lets
// the TCP handshake complete and then swallows every full-size segment. From
// every other layer it looks like a healthy port on a healthy host, and the
// connection simply hangs. `narc why` reads a blackholed path as a filtered
// port without this.
//
// Layering: this is a probe package, like scan and conns. It returns
// measurements and plain-string diagnosis, never doctor.Findings — turning facts
// into ranked findings with remedies is the aggregator's job (cmd, why). That
// keeps doctor free to consume path later without an import cycle.
package path

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// Hop is one rung of the path.
type Hop struct {
	TTL     int           `json:"ttl"`
	IP      string        `json:"ip,omitempty"`
	Name    string        `json:"name,omitempty"` // reverse DNS, best-effort
	RTT     time.Duration `json:"rtt_ns,omitempty"`
	Silent  bool          `json:"silent,omitempty"` // no answer — common and usually benign
	Dest    bool          `json:"dest,omitempty"`   // this is the target itself
	Unreach string        `json:"unreach,omitempty"`
}

// MTU is what the path will actually carry.
type MTU struct {
	// Family is "IPv4" or "IPv6": which protocol the path was measured over.
	// They are different paths, and an IPv6 blackhole is fixed with different
	// tools (ip6tables, ICMPv6 type 2).
	Family string `json:"family,omitempty"`
	// Interface is the MTU of the outgoing interface.
	Interface int `json:"interface"`
	// Ceiling is the largest packet narc could actually attempt: the interface
	// MTU, capped by what an IPv4 packet can express and by what the local
	// kernel would accept. Comparisons are made against this rather than against
	// Interface — loopback advertises 65536, one byte more than an IP packet can
	// hold, and measuring against the advertised value called every loopback
	// target a blackhole.
	Ceiling int `json:"ceiling"`
	// Kernel is what this kernel currently believes the path MTU to be (IP_MTU).
	Kernel int `json:"kernel"`
	// Measured is the largest IP packet that actually came back, or 0 if narc
	// couldn't measure (the target doesn't answer ICMP echo at all).
	Measured int `json:"measured"`
	// Signalled is the next-hop MTU from an ICMP "fragmentation needed" (ICMPv6
	// "packet too big"), when one arrived. Its presence is what separates a small path MTU (fine, PMTUD is
	// working) from a blackhole (not fine).
	Signalled int `json:"signalled,omitempty"`
	// Untestable is the smallest size this kernel refused to send for a reason
	// that is not "too big" — a driver queue limit, a permission. narc learned
	// nothing about the path at or above it, and will not call it a blackhole.
	Untestable int `json:"untestable,omitempty"`
	// Blackhole: large pings vanish and nothing told us why. That is what a
	// path that eats large packets looks like, and also a host or a firewall
	// that drops only large pings: TCP is what tells them apart (F143).
	Blackhole bool   `json:"blackhole"`
	Detail    string `json:"detail,omitempty"`
	Probed    bool   `json:"probed"`
}

// ResolverAnswer is one resolver's opinion of where the target lives.
type ResolverAnswer struct {
	Server string   `json:"server"`
	Addrs  []string `json:"addrs"`
	Err    string   `json:"err,omitempty"`
}

// Report is one path walk.
type Report struct {
	Target    string           `json:"target"`
	IP        string           `json:"ip,omitempty"`
	Hops      []Hop            `json:"hops"`
	MTU       MTU              `json:"mtu"`
	Resolvers []ResolverAnswer `json:"resolvers"`
	// Disagree is set when two resolvers answer with different address sets. A
	// split-horizon DNS handing out the wrong half is a genuine and very
	// confusing outage: everything is up, and half the clients can't find it.
	Disagree  bool          `json:"disagree"`
	StartedAt time.Time     `json:"started_at"`
	Elapsed   time.Duration `json:"elapsed_ns"`
	Skipped   []string      `json:"skipped"`
}

// ErrNoEcho is ProbeMTU's answer when the target ignores echo requests: there
// is nothing to measure, which is not the same as a path that is fine.
var ErrNoEcho = errors.New("target does not answer ICMP echo, so the path MTU can't be measured")

// ErrLossy means that the same size got through once and failed another time,
// again and again, so no size can be called the limit.
var ErrLossy = errors.New("the path loses too many packets to measure its MTU")

// Options tunes a walk.
type Options struct {
	MaxHops      int           // stop after this many (default 30)
	ProbeTimeout time.Duration // per-probe wait (default 800ms)
	MaxSilent    int           // give up after this many consecutive silent hops (default 4)
	ResolveNames bool          // reverse-DNS the hops
	SkipMTU      bool
	SkipHops     bool
	Resolvers    []string // DNS servers to compare; empty = read the system's
}

// DefaultOptions returns field-sane defaults. The timeout is deliberately short:
// a hop that hasn't answered in 800ms on a path you're actively debugging is not
// going to, and 30 hops × a generous timeout is longer than anyone will wait.
func DefaultOptions() Options {
	return Options{
		MaxHops:      30,
		ProbeTimeout: 800 * time.Millisecond,
		MaxSilent:    4,
		ResolveNames: true,
	}
}

func (o Options) withDefaults() Options {
	d := DefaultOptions()
	if o.MaxHops <= 0 {
		o.MaxHops = d.MaxHops
	}
	if o.ProbeTimeout <= 0 {
		o.ProbeTimeout = d.ProbeTimeout
	}
	if o.MaxSilent <= 0 {
		o.MaxSilent = d.MaxSilent
	}
	return o
}

// Run walks the path to ip and returns everything it could measure.
//
// target is the name as the user typed it (used for the resolver comparison);
// ip is the address to probe. A failure in one section never aborts the others —
// each records why it was skipped instead, because a blank section in a
// diagnostic tool reads as "fine" and must not.
func Run(ctx context.Context, target, ip string, opts Options) *Report {
	opts = opts.withDefaults()
	r := &Report{Target: target, IP: ip, StartedAt: time.Now()}

	if !opts.SkipHops {
		hops, err := Trace(ctx, ip, opts)
		if err != nil {
			r.Skipped = append(r.Skipped, "hops: "+err.Error())
		}
		r.Hops = hops
	}
	if !opts.SkipMTU {
		m, err := ProbeMTU(ctx, ip, opts)
		if err != nil {
			r.Skipped = append(r.Skipped, "path MTU: "+err.Error())
		}
		r.MTU = m
	}
	if isName(target) {
		r.Resolvers = compareResolvers(ctx, target, opts.Resolvers)
		r.Disagree = resolversDisagree(r.Resolvers)
	}
	if opts.ResolveNames && len(r.Hops) > 0 {
		nameHops(ctx, r.Hops)
	}

	r.Elapsed = time.Since(r.StartedAt)
	return r
}

// isName reports whether the target is a name worth asking several resolvers
// about. A literal address resolves to itself everywhere.
func isName(target string) bool {
	return target != "" && net.ParseIP(strings.Trim(target, "[]")) == nil
}

// LastHop returns the final hop narc saw, which is the most useful single line
// when a path stops short: it names where packets are actually dying.
func (r *Report) LastHop() (Hop, bool) {
	for i := len(r.Hops) - 1; i >= 0; i-- {
		if !r.Hops[i].Silent {
			return r.Hops[i], true
		}
	}
	return Hop{}, false
}

// Reached reports whether the walk actually arrived at the target.
func (r *Report) Reached() bool {
	for _, h := range r.Hops {
		if h.Dest {
			return true
		}
	}
	return false
}

// compareResolvers asks every configured resolver where the target is. They are
// asked in parallel — a dead resolver must not add its timeout to the others.
func compareResolvers(ctx context.Context, name string, servers []string) []ResolverAnswer {
	if len(servers) == 0 {
		servers = systemResolvers()
	}
	if len(servers) == 0 {
		return nil
	}
	out := make([]ResolverAnswer, len(servers))
	done := make(chan int, len(servers))
	for i, s := range servers {
		go func(i int, server string) {
			defer func() {
				if p := recover(); p != nil {
					out[i] = ResolverAnswer{Server: server, Err: fmt.Sprintf("panic: %v", p)}
				}
				done <- i
			}()
			out[i] = askResolver(ctx, server, name)
		}(i, s)
	}
	for range servers {
		<-done
	}
	return out
}

func askResolver(ctx context.Context, server, name string) ResolverAnswer {
	a := ResolverAnswer{Server: server}
	res := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
		},
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	addrs, err := res.LookupHost(cctx, name)
	if err != nil {
		a.Err = err.Error()
		return a
	}
	sort.Strings(addrs)
	a.Addrs = addrs
	return a
}

// resolversDisagree compares only the resolvers that actually answered. A
// resolver that timed out has no opinion, and treating silence as disagreement
// would fire this on every host with a stale second nameserver.
func resolversDisagree(answers []ResolverAnswer) bool {
	var first string
	seen := false
	for _, a := range answers {
		if a.Err != "" || len(a.Addrs) == 0 {
			continue
		}
		key := strings.Join(a.Addrs, ",")
		if !seen {
			first, seen = key, true
			continue
		}
		if key != first {
			return true
		}
	}
	return false
}

// nameHops reverse-resolves hop addresses in parallel, best-effort. A hop
// without a PTR is normal and not worth reporting.
func nameHops(ctx context.Context, hops []Hop) {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	done := make(chan struct{}, len(hops))
	n := 0
	for i := range hops {
		if hops[i].IP == "" {
			continue
		}
		n++
		go func(h *Hop) {
			defer func() {
				recover()
				done <- struct{}{}
			}()
			names, err := net.DefaultResolver.LookupAddr(cctx, h.IP)
			if err == nil && len(names) > 0 {
				h.Name = strings.TrimSuffix(names[0], ".")
			}
		}(&hops[i])
	}
	for i := 0; i < n; i++ {
		<-done
	}
}

// classifyMTU turns the raw measurement into the verdict, and is deliberately
// conservative about the word "blackhole".
//
//   - measured >= interface MTU: the path carries everything this host can send.
//   - measured < interface, and an ICMP "fragmentation needed" arrived: the path
//     MTU is genuinely smaller, and PMTU discovery is *working*. That is normal
//     on tunnels and PPPoE. Not a blackhole.
//   - measured < interface, and nothing came back: packets above `measured` are
//     being dropped silently. That is the blackhole, and it is the one that
//     hangs connections while every other layer reports health.
func classifyMTU(m MTU) MTU {
	if m.Ceiling == 0 {
		m.Ceiling = m.Interface
	}
	switch {
	case !m.Probed || m.Measured == 0:
		return m
	case m.Measured >= m.Ceiling:
		if m.Ceiling < m.Interface {
			m.Detail = fmt.Sprintf("carries the full %d bytes narc can send here "+
				"(the interface claims %d, above what an IP packet can hold)", m.Ceiling, m.Interface)
			return m
		}
		m.Detail = fmt.Sprintf("carries the full %d-byte interface MTU", m.Interface)
	case m.explained(m.Measured):
		m.Detail = fmt.Sprintf("path MTU is %d, signalled correctly by a hop (interface is %d) — "+
			"normal on a tunnel or PPPoE link", m.Measured, m.Interface)
	case m.Untestable != 0 && m.Measured >= m.Untestable-1:
		// The search stopped where this kernel stopped cooperating, not where the
		// path did. Saying "blackhole" here would blame the network for a local
		// limit narc ran into.
		m.Detail = fmt.Sprintf("carries at least %d bytes; this host refused to send anything "+
			"larger, so the path above that is untested", m.Measured)
	default:
		m.Blackhole = true
		m.Detail = fmt.Sprintf("pings above %d bytes vanish and nothing reports why "+
			"(interface MTU is %d): either the path drops large packets and %s is filtered, "+
			"or something drops large pings only",
			m.Measured, m.Ceiling, m.signalName())
		if m.Signalled != 0 {
			m.Detail += fmt.Sprintf("; a hop does report a limit, but of %d bytes, and those don't get through either", m.Signalled)
		}
	}
	return m
}

// signal records the limit that a hop reported; 0 is none. With several hops,
// the smallest is the one that counts.
func (m *MTU) signal(limit uint32) {
	if n := int(limit); n != 0 && (m.Signalled == 0 || n < m.Signalled) {
		m.Signalled = n
	}
}

// explained is true when the limit that was measured is the one a hop reported.
// A report of 1400 says nothing about packets of 1350 that vanish (F144).
func (m MTU) explained(measured int) bool {
	return m.Signalled != 0 && measured >= m.Signalled
}

// signalName is the ICMP message whose absence makes a blackhole.
func (m MTU) signalName() string {
	if m.Family == "IPv6" {
		return "an ICMPv6 'packet too big'"
	}
	return "an ICMP 'fragmentation needed'"
}

// MSS is the TCP segment size that fits the measured path: the MTU less the IP
// and TCP headers, which are 20 bytes longer over IPv6.
func (m MTU) MSS() int {
	if m.Family == "IPv6" {
		return m.Measured - 60
	}
	return m.Measured - 40
}

// Remedy is the next step when all that is known is that large pings vanish.
func (m MTU) Remedy() string {
	return "copy a large file to it and back over TCP; if that arrives, only pings are dropped and nothing is wrong; if it hangs, " + m.Clamp()
}

// Clamp is the fix for a blackhole. Clamping MSS is the thing that
// actually works, because it makes the endpoints negotiate a size the path can
// carry instead of relying on an ICMP message that is being dropped.
func (m MTU) Clamp() string {
	tool, msg := "iptables", "ICMP type 3 code 4"
	if m.Family == "IPv6" {
		// Filtering this one breaks IPv6 outright (RFC 4890 says never drop it),
		// because no router on the path will fragment instead.
		tool, msg = "ip6tables", "ICMPv6 type 2, packet too big"
	}
	return fmt.Sprintf("clamp MSS to the path: %s -t mangle -A FORWARD -p tcp --syn "+
		"-j TCPMSS --set-mss %d   (or find the hop filtering %s)", tool, m.MSS(), msg)
}
