package doctor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Andrea-Hasanllari/narc/internal/conflict"
	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/db"
	"github.com/Andrea-Hasanllari/narc/internal/hostdetail"
	"github.com/Andrea-Hasanllari/narc/internal/nic"
	"github.com/Andrea-Hasanllari/narc/internal/platform"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

func hostname() string {
	h, _ := os.Hostname()
	return h
}

// ---- environment discovery -------------------------------------------------

// locateNetwork fills in where this machine sits: its default route, the subnet
// on that interface, and its DNS resolvers. Best-effort — every consumer below
// handles the empty case by skipping and saying so.
// Location is where this machine sits on the network: the facts every other
// check is relative to. It is exported for callers that want those facts
// without paying for a full doctor run — `narc baseline` records them, and
// `narc drift` re-reads them to compare. Nothing here sends a packet; it is the
// route table, the interface's addresses and resolv.conf.
type Location struct {
	Iface     string   `json:"iface,omitempty"`
	Subnet    string   `json:"subnet,omitempty"`
	Gateway   string   `json:"gateway,omitempty"`
	Resolvers []string `json:"resolvers"`
}

// Locate reads this host's position on the network.
func Locate() Location {
	var r Report
	locateNetwork(&r)
	return Location{Iface: r.Iface, Subnet: r.Subnet, Gateway: r.Gateway, Resolvers: r.Resolvers}
}

func locateNetwork(r *Report) {
	iface, gw, ok := defaultRoute()
	if ok {
		r.Iface, r.Gateway = iface, gw
		r.Subnet = subnetFor(iface)
	}
	r.Resolvers = resolvers()
}

// subnetFor returns the first IPv4 CIDR configured on an interface.
func subnetFor(iface string) string {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return ""
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() == nil {
			continue
		}
		return (&net.IPNet{IP: n.IP.Mask(n.Mask), Mask: n.Mask}).String()
	}
	return ""
}

// resolvers reads nameservers from /etc/resolv.conf. Absent on Windows and on
// hosts using a pure-API resolver, in which case the DNS check skips itself.
func resolvers() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "nameserver" {
			out = append(out, fields[1])
		}
	}
	return out
}

// ---- checks ----------------------------------------------------------------

// checkCapabilities surfaces what narc itself couldn't look at. This runs first
// in spirit: every other check's silence is only trustworthy if narc could
// actually see. Info severity — a missing capability isn't a broken network.
func checkCapabilities(_ context.Context, r *Report, _ Options) {
	missing := platform.Missing()
	if len(missing) == 0 {
		r.ok("narc has every capability it needs")
		return
	}
	for _, c := range missing {
		remedy := "run `narc caps` for detail"
		if c.Name == "icmp" {
			remedy = "re-run with sudo, or allow unprivileged ICMP: " +
				"sysctl -w net.ipv4.ping_group_range='0 2147483647'"
		}
		if c.Name == "service-version" {
			remedy = "install nmap for service/version detection (TLS checks work without it)"
		}
		r.add(NewFinding(Info, "narc",
			fmt.Sprintf("%s unavailable — %s", c.Name, c.Impact), remedy,
		).WithDetail("%s", c.Detail))
	}
}

// checkSockets maps the conns inspector's anomalies onto findings. conns already
// computes per-process pressure and a copy-pasteable remedy for each, so this is
// a translation, not a second implementation.
func checkSockets(ctx context.Context, r *Report, _ Options) {
	c, err := conns.Local(conns.DefaultOptions())
	if err != nil {
		r.skip("socket inspection: %v", err)
		return
	}
	defer c.Close()

	rep, err := c.Collect(ctx)
	if err != nil {
		r.skip("socket inspection: %v", err)
		return
	}

	// Half-open connections are per-socket, not per-process, so they are counted
	// separately — the early return below used to skip them entirely, and a host
	// with a dead peer and no leak was reported as "no leaks or port pressure".
	// True, and the wrong answer.
	dead := map[string]int{}
	for _, s := range rep.Sockets {
		for _, f := range s.Flags {
			if f == "dead-peer" {
				dead[s.RemoteAddr]++
			}
		}
	}
	for peer, n := range dead {
		// One is a broken connection the application does not know about.
		// Several to the same peer is that host having gone away and taken its
		// connections with it, which is systemic rather than incidental.
		sev := Warning
		if n >= 3 {
			sev = Critical
		}
		r.add(NewFinding(sev, "sockets",
			fmt.Sprintf("%s to %s %s half-open — ESTABLISHED here, no answer there", words.Count(n, "connection"), peer, words.Noun(n, "is", "are")),
			fmt.Sprintf("the peer stopped answering data or keepalive probes. Restart the client holding them, "+
				"or shorten detection: SO_KEEPALIVE on the socket, or net.ipv4.tcp_keepalive_time")).
			WithDetail("they look healthy to the application and to ss, and hold a connection-pool slot " +
				"until the kernel gives up — which can be 15 minutes or never"))
	}

	if len(rep.Pressure) == 0 {
		if len(dead) == 0 {
			r.ok("%d sockets, no leaks, port pressure or half-open peers", len(rep.Sockets))
		}
		return
	}
	for _, p := range rep.Pressure {
		for _, flag := range p.Flags {
			sev, title := Warning, ""
			switch flag {
			case "close-wait-pileup":
				// An app that stops close()ing sockets does not recover on its
				// own — it climbs until it runs out of fds. Broken now.
				sev = Critical
				title = fmt.Sprintf("%s(%d) is leaking sockets — %d in CLOSE_WAIT",
					p.Process, p.PID, p.CloseWait)
			case "syn-sent-storm":
				sev = Critical
				title = fmt.Sprintf("%s(%d) can't reach its peer — %d connections stuck in SYN_SENT",
					p.Process, p.PID, p.SynSent)
			case "syn-sent-local":
				// The far end is this host, so nothing on the network is at
				// fault; conns's remedy names the listener and why it drops.
				sev = Critical
				title = fmt.Sprintf("%s(%d) can't connect to this host's own :%d — %d connections stuck in SYN_SENT",
					p.Process, p.PID, p.LocalPort, p.SynSent)
			case "socket-hog":
				title = fmt.Sprintf("%s(%d) holds %d sockets", p.Process, p.PID, p.Total)
			default:
				title = fmt.Sprintf("%s(%d): %s", p.Process, p.PID, flag)
			}
			r.add(NewFinding(sev, "sockets", title, p.Remedy))
		}
	}
	// Host-wide pressure (TIME_WAIT exhaustion, SYN_RECV backlog) is reported on
	// the report rather than per-process; conns already embeds the remedy in the
	// sentence, so keep it whole rather than re-deriving it.
	for _, flag := range rep.Flags {
		if strings.HasPrefix(flag, "time-wait:") || strings.HasPrefix(flag, "syn-recv:") {
			title, remedy := splitRemedy(flag)
			r.add(NewFinding(Warning, "sockets", title, remedy))
		}
	}
}

// splitRemedy pulls the advice half out of one of conns's combined sentences
// ("thing is wrong — do this"), so a doctor finding can keep them in separate
// fields without conns having to change shape.
func splitRemedy(s string) (title, remedy string) {
	if i := strings.Index(s, " — "); i >= 0 {
		return s[:i], s[i+len(" — "):]
	}
	return s, "see `narc conns` for detail"
}

// checkGateway confirms the default route actually answers. If this is broken,
// most other network symptoms are downstream of it — which is why it's called
// out separately rather than being one row in a sweep.
func checkGateway(ctx context.Context, r *Report, _ Options) {
	if r.Iface == "" {
		ok, detail := RouteSupport()
		if !ok {
			r.skip("gateway check: %s", detail)
			return
		}
		if iface6, _, ok := pickDefault(defaultRoutes6()); ok {
			// The host has a way out, just not over IPv4 (F109).
			r.reportUpstream(upstreamFacts{gate: gateNo4, iface: iface6, proxy: proxyEnv(), v6: probeUpstream(ctx, upstream6)})
			return
		}
		r.add(NewFinding(Critical, "route", "no default route on this host",
			"check link and DHCP: ip route; ip link"))
		return
	}

	f := upstreamFacts{gateway: r.Gateway, iface: r.Iface, proxy: proxyEnv()}
	if e := egressFor("udp4", upstream4[0]); e.kind != "" {
		f.tunnel4 = e.iface + " (" + e.kind + ")"
	}
	var wg sync.WaitGroup
	wg.Add(2)
	// Beyond the gateway, in parallel with the ping so it costs no extra time.
	go func() {
		defer wg.Done()
		f.v4 = probeUpstream(ctx, upstream4)
	}()
	go func() {
		defer wg.Done()
		if hasRoute(upstream6[0]) {
			f.v6 = probeUpstream(ctx, upstream6)
		}
	}()

	if r.Gateway == "" {
		// A point-to-point default has no next hop: the far end of the
		// tunnel is what forwards, and only traffic getting out can prove it.
		f.gate = gateNone
		wg.Wait()
		r.reportUpstream(f)
		return
	}

	opts := scan.DefaultOptions()
	opts.Ports = nil // liveness only
	opts.ResolveNames = false
	opts.Timeout = 1500 * time.Millisecond
	opts.Privileged = os.Geteuid() == 0

	if sc, err := scan.New(r.Gateway, opts); err == nil {
		var h scan.Host
		for got := range sc.Run(ctx) {
			h = got
		}
		switch {
		case h.ICMP:
			f.gate, f.gateRTT = gateUp, h.RTT
		case !platform.ICMPAvailable():
			// Don't call a gateway broken when narc was never able to ask. This
			// is the false-CRITICAL trap, and it's the one that would get the
			// tool uninstalled.
			f.gate = gateUnknown
		default:
			f.gate = gateSilent
			if _, there := scan.AnsweredARP(r.Gateway, arpFresh); there {
				f.gate = gateNoPing
			}
		}
	} else {
		r.skip("gateway check: %v", err)
	}
	wg.Wait()
	r.reportUpstream(f)
}

func (r *Report) reportUpstream(f upstreamFacts) {
	findings, oks, skips := judgeUpstream(f)
	r.add(findings...)
	for _, o := range oks {
		r.ok("%s", o)
	}
	for _, sk := range skips {
		r.skip("%s", sk)
	}
}

// checkDNS asks each configured resolver for a name under .invalid. That name
// does not exist (RFC 6761), and a working resolver says so without needing
// internet access.
func checkDNS(ctx context.Context, r *Report, _ Options) {
	if len(r.Resolvers) == 0 {
		r.skip("dns: no nameservers found in /etc/resolv.conf")
		return
	}
	// Side by side: three dead ones in a row would use up doctor's whole time.
	said := make([]dnsReply, len(r.Resolvers))
	var wg sync.WaitGroup
	for i, ns := range r.Resolvers {
		wg.Go(func() { said[i] = askResolver(ctx, net.JoinHostPort(ns, "53")) })
	}
	wg.Wait()
	judgeDNS(r, said)
}

// dnsReply is what a resolver said to the test question. The zero value is
// silence.
type dnsReply struct {
	answered bool
	code     dnsmessage.RCode
	cut      bool // narc's own time ran out before the resolver had its wait
}

// works is true for an answer that a resolver doing its job gives. The others
// (SERVFAIL, REFUSED) come from one that is up and can't, or won't, look names
// up for this host.
func (d dnsReply) works() bool {
	return d.answered && (d.code == dnsmessage.RCodeNameError || d.code == dnsmessage.RCodeSuccess)
}

func (d dnsReply) String() string {
	switch d.code {
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	}
	return fmt.Sprintf("error %d", d.code)
}

// judgeDNS takes one reply for each of r.Resolvers.
func judgeDNS(r *Report, said []dnsReply) {
	var dead, failing []string
	working := 0
	for i, d := range said {
		ns := r.Resolvers[i]
		switch {
		case d.works():
			working++
		case d.answered:
			failing = append(failing, ns+": "+d.String())
		case d.cut:
			r.skip("dns: %s had not answered when narc's time ran out", ns)
		default:
			dead = append(dead, ns)
		}
	}
	if len(failing) > 0 {
		// Up, so never "not answering". And no more than a warning: narc asked
		// for one name, and some resolvers refuse exactly this one (F121).
		r.add(NewFinding(Warning, "dns",
			fmt.Sprintf("%s up but can't look a test name up (%s)",
				words.Count(len(failing), "DNS resolver is", "DNS resolvers are"), strings.Join(failing, ", ")),
			"see if real names work: resolvectl query example.com, or getent hosts example.com; if not, "+
				"SERVFAIL means that it can't reach its own upstream, REFUSED that it does not serve this host"))
	}
	switch {
	case len(dead) == len(said):
		r.add(NewFinding(Critical, "dns",
			fmt.Sprintf("no configured DNS resolver is answering (%s)", strings.Join(dead, ", ")),
			"name resolution is down: check the resolver hosts, then /etc/resolv.conf",
		))
	case len(dead) > 0:
		remedy := "check the dead resolvers"
		if working > 0 {
			remedy = "lookups still work via the survivors, but you've lost redundancy — check the dead resolvers"
		}
		r.add(NewFinding(Warning, "dns",
			fmt.Sprintf("%d of %d DNS resolvers not answering (%s)", len(dead), len(said), strings.Join(dead, ", ")),
			remedy))
	case working == len(said):
		r.ok("%s answering", words.Count(working, "DNS resolver"))
	}
}

// askResolver sends the test question, and once more after a second: one lost
// packet is not a dead resolver.
func askResolver(ctx context.Context, server string) dnsReply {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(cctx, "udp", server)
	if err != nil {
		return dnsReply{cut: ctx.Err() != nil}
	}
	defer c.Close()
	defer context.AfterFunc(cctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })()

	id := uint16(rand.Uint32())
	q := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName("narc-probe.invalid."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
		}},
	}
	raw, err := q.Pack()
	if err != nil {
		return dnsReply{cut: true}
	}
	buf := make([]byte, 1500)
	for try := range 2 {
		// A refused port (ICMP) comes back as an error of either call.
		if _, err := c.Write(raw); err != nil {
			break
		}
		if try == 0 {
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
		} else {
			_ = c.SetReadDeadline(time.Time{}) // until cctx ends
			if cctx.Err() != nil {
				break
			}
		}
		for {
			n, err := c.Read(buf)
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					break // the next try
				}
				return dnsReply{}
			}
			var p dnsmessage.Parser
			if h, err := p.Start(buf[:n]); err == nil && h.Response && h.ID == id {
				return dnsReply{answered: true, code: h.RCode}
			}
		}
	}
	return dnsReply{cut: ctx.Err() != nil}
}

// checkLocalTLS inspects certificates on this host's own listening TCP ports.
// Expiry is the classic outage nobody sees coming, and it's free to check on
// ports we already know are open.
func checkLocalTLS(ctx context.Context, r *Report, _ Options) {
	o := conns.DefaultOptions()
	o.IncludeListen = true
	c, err := conns.Local(o)
	if err != nil {
		r.skip("local TLS check: %v", err)
		return
	}
	defer c.Close()
	rep, err := c.Collect(ctx)
	if err != nil {
		r.skip("local TLS check: %v", err)
		return
	}

	where := listenersOf(rep)
	if len(where) == 0 {
		return
	}
	judgeLocalCerts(r, readLocalCerts(ctx, where, time.Second))
}

// listener is where a local listener can be reached from this host.
type listener struct {
	at  netip.AddrPort
	any bool // it listens on every address, and at is only one of them
}

// localCert is what one listener said when asked for its certificate.
type localCert struct {
	listener
	cert hostdetail.Cert
	ok   bool  // it speaks TLS, and cert is its certificate
	err  error // narc could not tell
}

// readLocalCerts asks every listener on the address it listens on.
func readLocalCerts(ctx context.Context, where []listener, timeout time.Duration) []localCert {
	out := make([]localCert, len(where))
	slots := make(chan struct{}, 64)
	var wg sync.WaitGroup
	for i, l := range where {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			port := int(l.at.Port())
			c, ok, err := hostdetail.ReadCert(ctx, l.at.Addr().String(), port, timeout)
			if err != nil && l.any && l.at.Addr().Is6() {
				// "::" takes IPv4 too, and this host may have no ::1.
				c, ok, err = hostdetail.ReadCert(ctx, "127.0.0.1", port, timeout)
			}
			out[i] = localCert{l, c, ok, err}
		}()
	}
	wg.Wait()
	return out
}

// judgeLocalCerts turns the answers into findings. What was not read is said,
// because an expired certificate may be behind it.
func judgeLocalCerts(r *Report, answers []localCert) {
	var (
		healthy, plainText int
		unread             []string
		seen               = map[string]bool{}
	)
	for _, a := range answers {
		cert := a.cert
		if a.err != nil {
			unread = append(unread, a.at.String())
			continue
		}
		if !a.ok {
			plainText++
			continue
		}
		// One server on several addresses is one certificate to renew.
		key := fmt.Sprint(a.at.Port(), cert.Subject, cert.Issuer, cert.NotAfter)
		if seen[key] {
			continue
		}
		seen[key] = true
		days := cert.DaysLeft()
		switch {
		case days < 0:
			r.add(NewFinding(Critical, "tls",
				fmt.Sprintf("certificate on %s expired %s ago", a.at, cert.ExpiredFor()),
				"renew it — clients are already failing",
			).WithDetail("subject %q, issuer %q, expired %s",
				cert.Subject, cert.Issuer, cert.NotAfter.Format("2006-01-02")))
		case days < 7:
			r.add(NewFinding(Critical, "tls",
				fmt.Sprintf("certificate on %s expires in %s", a.at, words.Count(days, "day")),
				"renew now — this becomes an outage on "+cert.NotAfter.Format("2006-01-02"),
			).WithDetail("subject %q, issuer %q", cert.Subject, cert.Issuer))
		case days < 30:
			r.add(NewFinding(Warning, "tls",
				fmt.Sprintf("certificate on %s expires in %s", a.at, words.Count(days, "day")),
				"schedule renewal before "+cert.NotAfter.Format("2006-01-02"),
			).WithDetail("subject %q, issuer %q", cert.Subject, cert.Issuer))
		default:
			healthy++
		}
	}
	if healthy > 0 {
		r.ok("%s valid for 30+ days", words.Count(healthy, "local TLS certificate"))
	}
	if len(seen) == 0 && plainText > 0 {
		r.ok("%s, no TLS certificates to expire", words.Count(plainText, "local listener"))
	}
	if n := len(unread); n > 0 {
		shown := unread[:min(n, 5)]
		more := ""
		if n > len(shown) {
			more = fmt.Sprintf(" and %d more", n-len(shown))
		}
		r.skip("certificate expiry: %s could not be asked (%s%s)", words.Count(n, "local listener"), strings.Join(shown, ", "), more)
	}
}

// listenersOf is where each local TCP listener can be reached from this host. A
// listener on one address answers only there: asking 127.0.0.1 about it got a
// refusal, and that read as "no TLS certificates to expire" (F107).
func listenersOf(rep *conns.Report) []listener {
	seen := map[netip.AddrPort]bool{}
	var out []listener
	for _, s := range rep.Sockets {
		if s.State != "LISTEN" || !strings.HasPrefix(s.Proto, "tcp") {
			continue
		}
		addr, err := netip.ParseAddr(s.LocalAddr)
		if err != nil {
			continue
		}
		anyAddr := addr.IsUnspecified()
		switch addr = addr.Unmap(); addr {
		case netip.IPv4Unspecified():
			addr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		case netip.IPv6Unspecified():
			addr = netip.IPv6Loopback()
		}
		at := netip.AddrPortFrom(addr, uint16(s.LocalPort))
		if !seen[at] {
			seen[at] = true
			out = append(out, listener{at, anyAddr})
		}
	}
	return out
}

// checkDatabase folds database health into the same verdict as the network and
// socket layers — the cross-layer correlation that's the whole reason these live
// in one binary. Opt-in via $NARC_DSN, because narc must never guess at
// credentials or connect somewhere it wasn't pointed.
func checkDatabase(ctx context.Context, r *Report, opts Options) {
	if opts.DSN == "" {
		return
	}
	if opts.LoginRefused != nil {
		r.LoginRefused = opts.LoginRefused
		r.add(*opts.LoginRefused)
		return
	}
	engine, err := db.ParseEngine(db.EngineFromDSN(opts.DSN))
	if err != nil {
		r.skip("database: can't tell the engine from $NARC_DSN — run `narc db <engine>` directly")
		return
	}
	c, err := db.Open(ctx, engine, opts.DSN, db.DefaultOptions())
	if err != nil {
		f := NewFinding(Critical, "database",
			fmt.Sprintf("cannot connect to the %s in $NARC_DSN", engine),
			"check the server is up and the credentials are current: narc db "+string(engine),
		).WithDetail("%v", err) // already redacted by internal/db
		if x, ok := db.ExplainConnect(err, opts.DSN); ok {
			f = NewFinding(Critical, "database",
				fmt.Sprintf("cannot connect to the %s in $NARC_DSN: %s", engine, x.What), x.Fix).
				WithDetail("%s", x.Detail)
			if x.LoginRefused {
				r.LoginRefused = &f
			}
		}
		r.add(f)
		return
	}
	defer c.Close()

	rep, err := c.Collect(ctx)
	if err != nil {
		r.skip("database: %v", err)
		return
	}
	for _, g := range rep.NotChecked {
		r.skip("database %s: %s", rep.Server, g)
	}
	if len(rep.Flags) == 0 && rep.Blind() {
		return // the gap is the answer
	}
	if len(rep.Flags) == 0 && len(rep.NotChecked) > 0 {
		r.ok("%s %s: no blocking, no idle transactions — but not everything was checked", engine, rep.Server)
		return
	}
	if len(rep.Flags) == 0 {
		r.ok("%s %s healthy — no blocking, no idle transactions", engine, rep.Server)
		return
	}
	for _, flag := range rep.Flags {
		sev := Warning
		// A blocking chain means queries are stopped dead right now.
		if rep.Blocks(flag) {
			sev = Critical
		}
		r.add(NewFinding(sev, "database", fmt.Sprintf("%s: %s", rep.Server, flag), rep.Remedy(flag)))
	}
}

// checkLink maps the physical layer onto findings. It is the only check that
// looks *below* the IP stack, and it exists because every other check in this
// file will happily report a machine on a failing cable as healthy — the frames
// that survive are perfectly good frames.
//
// The sampling window is deliberately shorter here than `narc nic`'s own
// default: doctor is a fast triage sweep, and the checks run concurrently, so
// one second of overlap costs nothing against the slowest check. A shorter
// window sees fewer errors, which is the right trade for triage — anything bad
// enough to matter shows up in a second, and `narc nic --interval 10s` is the
// follow-up for an intermittent fault.
func checkLink(ctx context.Context, r *Report, _ Options) {
	ok, detail := nic.Support()
	if !ok {
		r.skip("link check: %s", detail)
		return
	}

	o := nic.DefaultOptions()
	o.Interval = time.Second
	o.DefaultIfaces = DefaultIfaces()
	rep, err := nic.Run(ctx, o)
	if err != nil {
		r.skip("link check: %v", err)
		return
	}
	judgeLinks(r, rep)
}

func judgeLinks(r *Report, rep *nic.Report) {
	var faults int
	for _, f := range rep.Findings {
		// nic reports unused ports and negotiated speed as notes for its own
		// table. On doctor's front page they are noise: nobody triaging an
		// outage needs to be told a spare NIC has no cable in it.
		if f.Severity == nic.Info {
			continue
		}
		faults++
		r.add(NewFinding(linkSeverity(f.Severity), "link", f.Title, f.Remedy).
			WithDetail("%s (evidence: %s)", f.Detail, f.Evidence))
	}

	for _, s := range rep.Skipped {
		r.skip("link check: %s", s)
	}
	// Error counters are judged as a change. Without a second sample, "no
	// errors" is a thing narc did not look at (F127).
	if faults == 0 && len(rep.Deltas) > 0 {
		r.ok("%s with no physical-layer errors", words.Count(len(rep.Deltas), "link"))
	}
}

// linkSeverity maps nic's severity onto doctor's. They are deliberately the
// same three levels; the mapping exists so nic stays free of a doctor import.
func linkSeverity(s nic.Severity) Severity {
	switch s {
	case nic.Critical:
		return Critical
	case nic.Warning:
		return Warning
	default:
		return Info
	}
}

// checkConflicts maps address conflicts onto findings. It reads the ARP cache
// this run has already populated — the gateway check above ARPs the gateway,
// and any sweep fills in the rest — so it sends nothing of its own.
//
// The window is short here for the same reason as the link check: doctor is
// fast triage and the checks run concurrently. A duplicate address flaps
// continuously, so a second is enough to catch one; `narc conflicts --interval
// 10s` is the follow-up when someone suspects a slower one.
func checkConflicts(ctx context.Context, r *Report, _ Options) {
	ok, detail := conflict.Support()
	if !ok {
		r.skip("conflict check: %s", detail)
		return
	}

	o := conflict.DefaultOptions()
	o.Interval, o.Samples = time.Second, 3
	o.Iface, o.Subnet = r.Iface, r.Subnet
	o.OnLink = OnLinkRoutes(r.Iface)
	o.LocalIPs = conflict.LocalIPv4()

	rep := conflict.Collect(ctx, o)

	var found int
	for _, f := range rep.Findings {
		// Shared MACs and recognised failovers are notes for the dedicated
		// command's benefit. On doctor's front page they are noise: every
		// network with a router or a redundant gateway would carry them
		// permanently, and a permanent finding is one people learn to ignore.
		if f.Severity == conflict.Info {
			continue
		}
		found++
		r.add(NewFinding(conflictSeverity(f.Severity), "address", f.Title, f.Remedy).
			WithDetail("%s (evidence: %s)", f.Detail, f.Evidence))
	}
	if found == 0 && rep.Neighbors > 0 {
		r.ok("no address conflicts among %s in the ARP cache", words.Count(rep.Neighbors, "neighbour"))
	}
	for _, s := range rep.Skipped {
		r.skip("conflict check: %s", s)
	}
}

func conflictSeverity(s conflict.Severity) Severity {
	switch s {
	case conflict.Critical:
		return Critical
	case conflict.Warning:
		return Warning
	default:
		return Info
	}
}
