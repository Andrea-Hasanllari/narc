package why

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/db"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/group"
	"github.com/Andrea-Hasanllari/narc/internal/hostdetail"
	"github.com/Andrea-Hasanllari/narc/internal/path"
	"github.com/Andrea-Hasanllari/narc/internal/plain"
	"github.com/Andrea-Hasanllari/narc/internal/platform"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// walk carries the state of one traversal.
type walk struct {
	report *Report
	target Target
	opts   Options
	// alt is the first address of the other IP family, for a dual-stacked
	// name — the one the walk does not use — or "".
	alt string
	// active is the layer being probed now, for Options.Progress.
	active string
	// dnsTime is how long the DNS row's lookup took, for the HTTP split.
	dnsTime time.Duration
	// port is the port the service layers (TLS, APP, DEP) are walked on: the
	// one named, or — with none named — the web port the scan found open
	// (F45). Everything before L4 keeps using target.Port, which stays 0.
	port int
	// serviceWait is how long the TLS and service probes waited for an answer.
	serviceWait time.Duration
}

func (w *walk) add(l Layer) {
	w.report.Layers = append(w.report.Layers, l)
	if l.Name == w.active {
		w.active = ""
	}
	w.emit()
}

// start marks a layer as in flight, for Options.Progress.
func (w *walk) start(name string) {
	w.active = name
	w.emit()
}

func (w *walk) emit() {
	if w.opts.Progress == nil {
		return
	}
	w.opts.Progress(Progress{
		Target: w.report.Target,
		IP:     w.report.IP,
		Layers: append([]Layer(nil), w.report.Layers...),
		Active: w.active,
	})
}

func (w *walk) run(ctx context.Context) {
	// SELF is about this host, so its slow half — reading the socket table —
	// runs alongside the walk rather than after it. The one thing it needs from
	// the walk is the resolved address, and it is handed that over a channel
	// rather than left to read it from the report: it used to do the latter, and
	// whenever the socket table was read faster than DNS answered it reported
	// "target never resolved" about a target that resolved a moment later.
	ipCh := make(chan string, 1)
	selfCh := make(chan Layer, 1)
	// dumped closes once SELF has its picture of the socket table. The walk's
	// own connections wait for it: SELF is "what this host was doing to the
	// target", and a table read after narc's first connect counted narc
	// (BUG-10). Closed on every path, so the walk can never wait on a probe
	// that failed.
	dumped := make(chan struct{})
	var dumpOnce sync.Once
	markDumped := func() { dumpOnce.Do(func() { close(dumped) }) }
	go func() {
		defer markDumped()
		defer func() {
			if p := recover(); p != nil {
				selfCh <- Layer{Name: LayerSelf, Status: Skipped,
					Detail: fmt.Sprintf("socket inspection failed internally: %v", p)}
			}
		}()
		if w.opts.NoSelf {
			selfCh <- Layer{Name: LayerSelf, Status: NA, Detail: "not checked (--no-self)"}
			return
		}
		selfCh <- w.probeSelf(ctx, ipCh, markDumped)
	}()
	defer func() { w.add(<-selfCh) }()
	// Runs before the wait above: when the walk panics before it has an address,
	// SELF must not wait for one until the time is up (F138).
	defer close(ipCh)

	w.start(LayerDNS)
	ip, ok := w.probeDNS(ctx)
	if !ok {
		ipCh <- ""
		w.unreachedFrom(LayerL3)
		return
	}
	w.report.IP = ip
	ipCh <- ip
	// DNS opens nothing to the target; L3 is where narc's connections start.
	// The table is a netlink dump that takes milliseconds, so the cap only
	// matters on a host where it has hung, and then a slightly impure SELF
	// beats a stalled walk.
	select {
	case <-dumped:
	case <-time.After(300 * time.Millisecond):
	case <-ctx.Done():
	}

	// A dual-stacked name is walked over the family this host's applications
	// try first (IPv6, when there is a route for it), and the other family is
	// checked alongside. Walking only IPv4 — as narc used to — reported
	// "healthy" for the path nobody was using whenever IPv6 was the broken half.
	w.start(LayerL3)
	altCh := make(chan reach, 1)
	if w.alt != "" {
		go func() {
			r := reach{cut: true} // no verdict on this family, should the probe panic
			defer func() { _ = recover(); altCh <- r }()
			r = w.reaches(ctx, w.alt)
		}()
	}
	ev := w.gather(ctx, ip)
	if w.alt != "" {
		alt := <-altCh
		cut := ev.cut || ev.unsent != nil || alt.cut // then silence is no verdict on either family
		altOK := alt.answered
		primaryOK := reached(ev, w.target.Port)
		switch {
		case w.target.Port != 0 && ev.tcpRefused && !ev.tcpOpen && alt.open:
			// Refused on the preferred family, open on the other: clients
			// connect over the other one at once, so that is the walk.
			refused := ip
			ip = w.alt
			w.report.IP = ip
			ev = w.gather(ctx, ip)
			defer func() { w.refusedFamilyNote(refused, ip) }()
		case !cut && !primaryOK && altOK:
			// The preferred family is the broken one. Walk the one that works,
			// so TLS and APP still get judged, and lead with the stall.
			broken := ip
			ip = w.alt
			w.report.IP = ip
			ev = w.gather(ctx, ip)
			defer func() { w.familyFinding(broken, ip, true) }()
		case !cut && primaryOK && !altOK:
			defer func() { w.familyFinding(w.alt, ip, false) }()
		}
	}
	if w.target.Port == 0 {
		w.confirmTLSPort(ctx, ip, &ev)
	}
	l3, l4 := classify(ev, w.target.Port)
	if !w.opts.NoPath && !ev.mtuProbed && l3.Status == OK {
		// Say the blackhole check did not run rather than let a clean row imply
		// it passed.
		why := "out of time"
		if !expired(ctx) {
			why = mtuUnread(ev.mtuErr, platform.ICMPAvailable())
		}
		l3.Detail += " · path MTU not checked (" + why + ")"
	}
	// "Unreachable" is a much more useful answer when it says *where*. Only walk
	// the path once L3 has actually failed — on a working path it would be pure
	// cost, and the hop list belongs in `narc path` anyway.
	if l3.Status == Broken && l3.Verdict == "" {
		if seg, ok := onLink(ip, localSegments()); ok {
			// No router to find: ask the neighbour table what the kernel heard.
			mac, answered := scan.AnsweredARP(ip, time.Since(w.report.StartedAt)+time.Second)
			onLinkLayer(&l3, w.target.String(), ip, seg, mac, answered)
		} else if !w.opts.NoPath {
			w.addLastHop(ctx, ip, &l3)
		}
	}
	w.report.ranOut = ev.cut
	w.add(l3)
	w.add(l4)
	if l3.Status == Broken || l4.Status == Broken || l4.Status == Unreached || l4.Status == Skipped {
		w.unreachedFrom(LayerTLS)
		return
	}
	if w.target.Port == 0 {
		w.port = webPort(ev.openPorts)
		if w.port == 0 {
			// No port, and no web port to assume: there is no single service
			// to interrogate. Say so once rather than printing three rows of
			// "n/a".
			example := 443
			if len(ev.openPorts) > 0 {
				example = ev.openPorts[0] // one that is actually there
			}
			w.add(Layer{Name: LayerTLS, Status: NA, Detail: "name a port for the service layers, e.g. " +
				net.JoinHostPort(w.target.Host, strconv.Itoa(example))})
			w.add(Layer{Name: LayerApp, Status: NA})
			w.add(Layer{Name: LayerDep, Status: NA})
			return
		}
		// The commonest first target is a website, typed without a port.
		// Stopping at "open: 80,443" left TLS — the layer most often
		// broken on one — unexamined, and the verdict said "healthy" about
		// a site with an expired certificate (F45). The report says which
		// port the service rows speak for, so the verdict is never read as
		// covering more than it did.
		w.report.WalkedPort = w.port
		if l := w.report.layer(LayerL4); l != nil {
			l.Detail += fmt.Sprintf(" · TLS and APP walked on %d", w.port)
			w.emit()
		}
	}

	w.service(ctx, ip, ev)
}

// service walks TLS, APP and DEP on a port that accepted a connection.
func (w *walk) service(ctx context.Context, ip string, ev evidence) {
	// One probe feeds both TLS and APP. It is handed the name the user typed as
	// well as the address: the name goes out as SNI and is what the certificate
	// is verified against, and the address is where the packets go, so TLS is
	// judged on the same path L3 and L4 just measured.
	if expired(ctx) {
		w.add(w.outOfTime(LayerTLS, "not asked yet"))
		w.add(w.outOfTime(LayerApp, "not asked yet"))
		w.add(Layer{Name: LayerDep, Status: Unreached, Detail: notPast})
		return
	}
	w.start(LayerTLS)
	handshake := ev.tcpElapsed
	if handshake == 0 {
		// A port chosen from the scan has no timed handshake of its own; a
		// handshake costs one round trip, which the ping measured.
		handshake = ev.rtt
	}
	w.serviceWait = serviceBudget(handshake)
	det := hostdetail.Probe(ctx, ip, []int{w.port}, hostdetail.Options{
		Timeout:    w.serviceWait,
		ServerName: w.target.Host,
		Deep:       w.opts.Deep,
	})
	tlsLayer := w.probeTLS(det)
	cut := expired(ctx)
	if cut && len(det.Certs) == 0 && !hostdetail.IsOT(w.port) {
		tlsLayer = w.outOfTime(LayerTLS, "no certificate had been read")
	}
	w.add(tlsLayer)
	if tlsUnread(det, w.port) && conventionalTLSPort(w.port) {
		if !cut && w.confirmBlackhole(ev, arrived{}) {
			w.report.layer(LayerTLS).blamePath()
		}
		// The service could not be asked anything: a plain-text probe of a
		// TLS port gets nginx's "plain HTTP request was sent to HTTPS port",
		// a 400 that used to read as a healthy APP row.
		w.add(Layer{Name: LayerApp, Status: Skipped, Subject: "—",
			Detail: "not asked — the TLS handshake did not finish"})
		w.add(Layer{Name: LayerDep, Status: Unreached, Detail: notPast})
		return
	}
	failed, why := tlsFailureOf(det, w.port)
	spoke := failed == tlsRefused || failed == tlsUnreadable || failed == tlsBroken
	if spoke && conventionalTLSPort(w.port) && !answersPlainHTTP(det) {
		// The server is there and answers, so it is not one that is silent.
		w.add(Layer{Name: LayerApp, Status: Skipped, Subject: "—", Detail: "not asked — no TLS handshake succeeded"})
		w.add(Layer{Name: LayerDep, Status: Unreached, Detail: notPast})
		return
	}
	w.start(LayerApp)
	appLayer := w.probeApp(det)
	if cut && (len(det.Services) == 0 || det.Services[0].Banner == "") {
		appLayer = w.outOfTime(LayerApp, "nothing had identified the service")
	}
	// One real request, timed, when the port speaks HTTP and TLS has not
	// already failed: the split between network and server is the answer to
	// "it's slow" (F21).
	if ok, overTLS := httpService(det); (ok || w.silentWebPort(det)) && tlsLayer.Status != Broken {
		w.report.HTTP = probeHTTP(ctx, ip, w.port, w.target.Host, w.target.Path, overTLS, w.dnsTime)
		h := w.report.HTTP
		samePort, sameName := h.httpsHere()
		tlsRow := w.report.layer(LayerTLS)
		if samePort && sameName {
			// Every user is sent to a handshake that fails, and the redirect
			// alone read as a healthy plain-text service (F194, F202).
			w.redirectToNothing(tlsRow, failed, why)
			w.emit()
			if failed == tlsHung && w.confirmBlackhole(ev, arrived{}) {
				tlsRow.blamePath()
			}
			w.add(Layer{Name: LayerApp, Status: Skipped, Subject: "—",
				Detail: "not asked — plain HTTP is sent on to https on this port, and no TLS handshake succeeded there"})
			w.add(Layer{Name: LayerDep, Status: Unreached, Detail: notPast})
			return
		}
		// What an HTTPS port says to plain HTTP, and a web server can say too.
		as400 := h.Status == http.StatusBadRequest && !overTLS &&
			(tlsUnread(det, w.port) || spoke || failed == tlsClosed)
		switch {
		case tlsRow.Status == Degraded:
		case as400 && failed == tlsClosed && conventionalTLSPort(w.port) && !w.target.IsAddr:
			w.closedBeside400(tlsRow, w.failedWords(failed, why))
			w.emit()
		case spoke: // probeTLS has said what that proves
		case (as400 || samePort) && failed != tlsPlain:
			tlsRow.Status, tlsRow.Subject, tlsRow.Detail = Skipped, "—", w.failedWords(failed, why)+" — the certificate was not read"
			w.emit()
		case h.Status > 0 && !as400 && !overTLS && tlsRow.Status == Skipped:
			// The handshake got nowhere, and a plain request did.
			tlsRow.Status, tlsRow.Subject, tlsRow.Detail = NA, "—", "not TLS"
			w.emit()
		}
		switch {
		case h.Status == 0 && h.Err != "" && expired(ctx):
			// The server had less than its wait, so silence is no verdict (F146).
			late := w.outOfTime(LayerApp, "GET "+pathOf(h.URL)+" had no answer yet")
			if strings.HasPrefix(appLayer.Detail, "HTTP/") && appLayer.Status != OK {
				// The HEAD alone is one sign, which is not an outage (F161).
				f := doctor.NewFinding(doctor.Warning, "app", "a HEAD request for / got: "+appLayer.Detail+", and "+late.Detail,
					"give narc the time to ask with GET: raise --timeout")
				appLayer.Verdict = fmt.Sprintf("the network is fine, and %s answers a HEAD request for / with %s. "+
					"narc's time ran out before it had an answer to GET, which is what users send: raise --timeout.", w.report.Target, appLayer.Detail)
				appLayer.Status, appLayer.Finding, appLayer.Detail = Degraded, &f, ""
			} else if appLayer.Status == Degraded {
				// The HEAD had its full wait, and its silence stands.
				appLayer.Extra = append(appLayer.Extra, doctor.NewFinding(doctor.Info, "app", late.Detail, "give narc more time: --timeout"))
			} else {
				appLayer = late
			}
		default:
			judgeHTTP(&appLayer, h, w.report.Target)
			// Beside a handshake that fails, these are no healthy page, and no
			// proof of an HTTPS port either (F194, F197). A fault that the
			// requests did show stays (F201).
			unsure := ""
			switch {
			case appLayer.Status != OK:
			case samePort:
				unsure = "plain HTTP is sent on to " + plain.Cut(h.Location, 60) + " — if that is this host, ask narc by that name"
			case as400:
				unsure = "answers plain HTTP with 400, as an HTTPS port does, and no TLS handshake succeeded"
			}
			if unsure != "" {
				appLayer = Layer{Name: LayerApp, Status: Skipped, Subject: appLayer.Subject, Detail: unsure}
			}
		}
		if h.stalled() && w.confirmBlackhole(ev, h.arrived) {
			appLayer.blamePath()
		}
	}
	w.add(appLayer)

	if tlsLayer.Status == Broken || appLayer.Status == Broken {
		w.add(Layer{Name: LayerDep, Status: Unreached})
		return
	}
	w.start(LayerDep)
	w.add(w.probeDep(ctx, ip, det))
}

// silentWebPort is true when the HEAD got nothing on a port that serves plain
// HTTP by custom. Some servers ignore or drop HEAD and serve their pages, so the
// GET is sent all the same (F171).
func (w *walk) silentWebPort(det *hostdetail.Report) bool {
	return len(det.Certs) == 0 && len(det.Services) > 0 && det.Services[0].State == "open" &&
		det.Services[0].Source == "port" && hostdetail.PlainHTTP(w.port) && !conventionalTLSPort(w.port)
}

// tlsUnread is true when the TLS handshake ran out of time and nothing else
// says the port is plain text: it is a conventional TLS port, or narc's own
// probe could not name the service either. A recognised plain-text service
// whose server simply waits for the client to speak (Modbus does) is "not
// TLS", as before.
func tlsUnread(det *hostdetail.Report, port int) bool {
	if len(det.Certs) > 0 || len(det.TLSTimedOut) == 0 {
		return false
	}
	if conventionalTLSPort(port) || len(det.Services) == 0 {
		return true
	}
	s := det.Services[0]
	return s.Name == "" || s.Name == "unknown" ||
		s.Source == "port" && hostdetail.PlainHTTP(port) || // a guess names nothing
		s.HTTPStatus == http.StatusBadRequest // what an HTTPS server says to plain HTTP
}

// hungHandshake makes the TLS row a warning: the port is TLS, and the handshake
// did not finish.
func (w *walk) hungHandshake(l *Layer) {
	f := doctor.NewFinding(doctor.Warning, "tls",
		fmt.Sprintf("%s accepts connections and did not finish the TLS handshake in %s", portSubject(w.port), roundDur(w.serviceWait)),
		fmt.Sprintf("a stuck process or a very slow one: on that host, ss -lnt 'sport = :%d' (a Recv-Q that stays above 0 means it does not accept), then its log", w.port))
	l.Status, l.Subject, l.Finding, l.Detail = Degraded, "—", &f, "the certificate was not read"
	l.Verdict = fmt.Sprintf("the network is fine and %s accepts connections, but the TLS handshake was not finished after %s. "+
		"the service is stuck or very slow, and its certificate was not read.", w.report.Target, roundDur(w.serviceWait))
}

// tlsFailure is what a port without a certificate did with narc's handshake.
type tlsFailure int

const (
	tlsPlain      tlsFailure = iota // answered with something else, or was not asked
	tlsHung                         // ran out of time
	tlsRefused                      // sent a TLS alert, so the port does speak TLS
	tlsUnreadable                   // answered, and narc could not use the answer: narc's limit, not a fault
	tlsBroken                       // answered with what no client accepts
	tlsClosed                       // the connection ended without a word, which proves nothing
)

// tlsFailureOf also returns the server's alert, what was wrong with its answer, or
// why there was no connection.
func tlsFailureOf(det *hostdetail.Report, port int) (f tlsFailure, why string) {
	err := det.TLSErrs[port]
	var op *net.OpError
	switch {
	case len(det.TLSTimedOut) > 0:
		return tlsHung, ""
	case hostdetail.TLSAlert(err) != "":
		return tlsRefused, hostdetail.TLSAlert(err)
	case errors.As(err, &op) && op.Op == "dial":
		return tlsClosed, op.Err.Error()
	case hostdetail.TLSBroken(err) != "":
		return tlsBroken, hostdetail.TLSBroken(err)
	case hostdetail.TLSUnreadable(err) != "":
		return tlsUnreadable, plain.Cut(hostdetail.TLSUnreadable(err), 80)
	case err != nil && !hostdetail.TLSPlainText(err):
		return tlsClosed, ""
	}
	return tlsPlain, ""
}

// noCommonCipher is true for the alerts of a server that found nothing to agree
// on in narc's offer. Go no longer offers every cipher that other clients do, so
// the server may serve them well (F204).
func noCommonCipher(alert string) bool {
	return alert == "handshake failure" || alert == "insufficient security level"
}

// answersPlainHTTP is true when the HEAD without TLS got an answer worth judging.
// A 400 is not: an HTTPS port says it to everyone who comes without TLS.
func answersPlainHTTP(det *hostdetail.Report) bool {
	return len(det.Services) > 0 && det.Services[0].HTTPStatus > 0 && det.Services[0].HTTPStatus != http.StatusBadRequest
}

// failedWords says what the server did, to follow the name of the port.
func (w *walk) failedWords(f tlsFailure, why string) string {
	switch f {
	case tlsHung:
		return "did not finish the TLS handshake in " + roundDur(w.serviceWait)
	case tlsRefused:
		return "refused the TLS handshake (" + why + ")"
	case tlsBroken:
		return "failed the TLS handshake (" + why + ")"
	case tlsUnreadable:
		return "answered the TLS handshake with something narc could not read (" + why + ")"
	case tlsClosed:
		if why != "" {
			return "took no connection for a TLS handshake (" + why + ")"
		}
		return "closed the connection in place of a TLS handshake"
	}
	return "answered a TLS handshake with plain text"
}

// failedHandshake makes the TLS row a warning about a port that is TLS and that
// no client gets into. did is what it did with the handshake.
func (w *walk) failedHandshake(l *Layer, did string) {
	seen := "openssl s_client -connect " + net.JoinHostPort(w.target.Host, strconv.Itoa(w.port))
	if !w.target.IsAddr {
		seen += " -servername " + w.target.Host
	}
	f := doctor.NewFinding(doctor.Warning, "tls", portSubject(w.port)+" "+did,
		"see it again with: "+seen+" — then check the server's certificate, the names it serves and the TLS versions it allows")
	l.Status, l.Subject, l.Finding, l.Detail = Degraded, "—", &f, "the certificate was not read"
	l.Verdict = fmt.Sprintf("the network is fine, but %s %s. "+
		"clients that ask as narc does get no further.", w.report.Target, did)
}

// brokenHandshake is the TLS row for an answer that no client accepts, asked by
// name or by address.
func (w *walk) brokenHandshake(l *Layer, why string) {
	did := w.failedWords(tlsBroken, why)
	remedy := "ask from another network, or on that host itself: if it works there, something on this path changes the data; if not, it is the server"
	verdict := fmt.Sprintf("the answer of %s to a TLS handshake arrived damaged or changed. "+
		"either something on the path does that, or the server does.", w.report.Target)
	if why == hostdetail.WrongKey {
		remedy = "on that host, compare the two files its TLS is set up with: openssl x509 -noout -pubkey -in cert.pem and " +
			"openssl pkey -pubout -in key.pem must print the same key. install the pair that belongs together, and restart the service"
		verdict = fmt.Sprintf("the network is fine, but %s %s. no client that checks accepts that.", w.report.Target, did)
	}
	f := doctor.NewFinding(doctor.Warning, "tls", portSubject(w.port)+" "+did, remedy)
	l.Status, l.Subject, l.Finding, l.Detail = Degraded, "—", &f, "the certificate was not checked"
	l.Verdict = verdict
}

// closedBeside400 is the TLS row for a usual TLS port that closes on a handshake
// and says 400 to plain HTTP. A broken HTTPS server does that, and so does a
// plain one that has no page at that path.
func (w *walk) closedBeside400(l *Layer, did string) {
	f := doctor.NewFinding(doctor.Warning, "tls",
		portSubject(w.port)+" "+did+", and answers plain HTTP with 400",
		fmt.Sprintf("if it should speak TLS, check its certificate and the service's log on that host. "+
			"if it is meant to be plain HTTP, add the path of a page it has to: narc why http://%s/",
			net.JoinHostPort(w.target.Host, strconv.Itoa(w.port))))
	l.Status, l.Subject, l.Finding, l.Detail = Degraded, "—", &f, "the certificate was not read"
	l.Verdict = fmt.Sprintf("the network is fine, but %s %s, and answers plain HTTP with 400. "+
		"either its TLS is set up wrong, or it is a plain HTTP port that wants another request.", w.report.Target, did)
}

// redirectToNothing is the TLS row for a port that sends plain HTTP to https on
// itself, where no handshake succeeds. Unless the port has shown that it speaks
// TLS, a plain service behind a proxy that does the TLS looks the same from
// here, so both causes are named (F198).
func (w *walk) redirectToNothing(l *Layer, failed tlsFailure, why string) {
	did := w.failedWords(failed, why)
	cause := "its TLS is set up wrong"
	switch failed {
	case tlsRefused, tlsUnreadable, tlsBroken:
		return // it speaks TLS, and probeTLS has said whether that is a fault (F204)
	case tlsHung:
		cause = "its TLS is stuck or very slow"
	case tlsPlain:
		cause = "its TLS is not switched on"
	}
	f := doctor.NewFinding(doctor.Warning, "tls",
		portSubject(w.port)+" sends plain HTTP to https on itself, and "+did,
		"ask it as its users do, through the proxy if there is one: if that works, this port is only meant for the proxy. "+
			"if there is none, "+cause+": check the service's log on that host")
	l.Status, l.Subject, l.Finding, l.Detail = Degraded, "—", &f, "the certificate was not read"
	l.Verdict = fmt.Sprintf("the network is fine, but whoever opens %s is sent to https on the same port, which %s. "+
		"either %s, or it is a plain port behind a proxy that does the TLS.", w.report.Target, did, cause)
}

// serviceBudget is the time the TLS and service probes get, per connection.
// A fixed 2 s was less than one TCP handshake to a slow server, so the TLS
// probe timed out before it had said hello. Four handshakes' worth covers
// TCP, the TLS exchange and the server's own think time, with 2 s as the
// floor and 8 s as the ceiling (the walk as a whole still has --timeout).
func serviceBudget(tcpHandshake time.Duration) time.Duration {
	b := 4 * tcpHandshake
	switch {
	case b < 2*time.Second:
		return 2 * time.Second
	case b > 8*time.Second:
		return 8 * time.Second
	}
	return b
}

// addLastHop names the final router that answered, so an unreachable target
// becomes "packets stop after 198.51.100.38" instead of a shrug. That single
// address is usually enough to know whose problem it is.
func (w *walk) addLastHop(ctx context.Context, ip string, l *Layer) {
	defer func() { recover() }() // a probe failure must not lose the L3 verdict

	o := path.DefaultOptions()
	o.SkipMTU, o.ResolveNames = true, false
	o.ProbeTimeout = 500 * time.Millisecond
	o.MaxSilent = 3
	hops, err := path.Trace(ctx, ip, o)
	if err != nil || len(hops) == 0 || expired(ctx) { // half a walk ends at the wrong hop
		return
	}
	r := &path.Report{Hops: hops}
	last, ok := r.LastHop()
	if !ok {
		l.Verdict = fmt.Sprintf("%s isn't reachable, and nothing on the path answered either — "+
			"the break is on this side, at the first hop.", w.target.String())
		return
	}
	if last.Unreach != "" && isOwnAddress(last.IP) {
		// The "router" is this machine: its own kernel gave up before a packet
		// left. Blaming it as a hop on the path would send the reader to look at
		// a router that does not exist.
		l.Finding.Detail = fmt.Sprintf("this host reports %q for it", last.Unreach)
		l.Verdict = fmt.Sprintf("%s isn't reachable, and the refusal comes from this host itself (%s): "+
			"it has no working way to send there. check `ip route get %s`.", w.target.String(), last.Unreach, ip)
		return
	}
	if last.Unreach != "" {
		l.Finding.Detail = fmt.Sprintf("%s reports %q", last.IP, last.Unreach)
		l.Verdict = fmt.Sprintf("%s isn't reachable: %s is actively rejecting it (%s). "+
			"that router is where to look, not the target.", w.target.String(), last.IP, last.Unreach)
		return
	}
	l.Finding.Detail = fmt.Sprintf("packets get as far as %s (hop %d), then stop", last.IP, last.TTL)
	l.Verdict = fmt.Sprintf("%s isn't reachable. packets get as far as %s and stop there — "+
		"this is the network, and that hop is where to start.", w.target.String(), last.IP)
}

// unreachedFrom marks every layer from name onward as never probed, so a broken
// early layer doesn't leave later rows silently missing.
func (w *walk) unreachedFrom(name string) {
	detail := ""
	if w.report.undecided() && w.report.ExitCode() != 2 {
		detail = notPast // nothing broke, so the usual words would be untrue
	}
	order := []string{LayerDNS, LayerL3, LayerL4, LayerTLS, LayerApp, LayerDep}
	start := 0
	for i, n := range order {
		if n == name {
			start = i
			break
		}
	}
	for _, n := range order[start:] {
		if w.report.layer(n) == nil {
			w.add(Layer{Name: n, Status: Unreached, Detail: detail})
		}
	}
}

// ---- DNS -------------------------------------------------------------------

// probeDNS resolves the target and returns the address the rest of the walk uses.
func (w *walk) probeDNS(ctx context.Context) (string, bool) {
	if w.target.IsAddr {
		w.add(Layer{Name: LayerDNS, Subject: w.target.Host, Status: NA, Detail: "literal address, nothing to resolve"})
		return w.target.Host, true
	}

	cctx, cancel := context.WithTimeout(ctx, LookupTime)
	defer cancel()
	servers := w.askServersIfSlow(cctx, ctx)
	t0 := time.Now()
	addrs, err := net.DefaultResolver.LookupHost(cctx, w.target.Host)
	w.dnsTime = time.Since(t0)
	if err != nil && expired(ctx) {
		w.add(w.outOfTime(LayerDNS, "the lookup had not finished"))
		return "", false
	}
	if err != nil {
		if local := scan.CanSend(); local != nil {
			w.add(Layer{Name: LayerDNS, Subject: w.target.Host, Status: Skipped,
				Detail: fmt.Sprintf("not looked up: %s", noMeans(local))})
			return "", false
		}
	}
	if err != nil || len(addrs) == 0 {
		w.add(failedLookup(w.target.Host, err, err != nil && cctx.Err() != nil, servers))
		return "", false
	}

	w.report.Addresses = addrs
	pick, alt := pickFamily(addrs, routable)
	w.alt = alt
	detail := dnsDetail(pick, addrs)
	w.add(resolved(w.target.Host, detail, w.dnsTime))
	return pick, true
}

// LookupTime is how long a name gets. The system waits 5 s for a DNS server
// that is dead and then asks the next (resolv.conf(5), "timeout"), so a shorter
// limit calls a name dead that every program here can still use (F130).
const LookupTime = 8 * time.Second

// slowLookup is longer than any lookup that a DNS server answered at once, and
// shorter than the 5 s that a dead one costs. Reasoned, not measured.
const slowLookup = 4 * time.Second

// dnsServers is what this host's DNS servers said to a direct question.
type dnsServers struct{ silent, all []string }

// askServersIfSlow asks each DNS server directly once the lookup has taken
// slowLookup, so that the answer is there when the lookup's time is up. A lookup
// that takes long is no proof of a dead DNS: it waits 5 s for each dead server,
// and does so again for each search domain (F142).
func (w *walk) askServersIfSlow(lookup, walk context.Context) <-chan dnsServers {
	ch := make(chan dnsServers, 1)
	go func() {
		var s dnsServers
		defer func() { _ = recover(); ch <- s }()
		select {
		case <-time.After(slowLookup):
			s.silent, s.all = doctor.SilentResolvers(walk)
		case <-lookup.Done():
		}
	}()
	return ch
}

func failedLookup(host string, err error, stopped bool, servers <-chan dnsServers) Layer {
	if stopped {
		// narc stopped it. The servers are what can tell a dead DNS from a slow one.
		if s := <-servers; len(s.all) == 0 || len(s.silent) < len(s.all) {
			return unfinishedLookup(host, s)
		}
	}
	return noAddress(host, err)
}

func unfinishedLookup(host string, s dnsServers) Layer {
	l := Layer{Name: LayerDNS, Subject: host, Status: Skipped,
		Detail: fmt.Sprintf("the lookup had not finished after %s", roundDur(LookupTime))}
	if len(s.silent) > 0 {
		silent := fmt.Sprintf("%d of %s did not answer (%s)", len(s.silent),
			words.Count(len(s.all), "DNS server", "DNS servers"), strings.Join(s.silent, ", "))
		l.Detail += " · " + silent
		l.Verdict = fmt.Sprintf("narc can't tell whether %s works: looking it up had not finished after %s. "+
			"%s, and every program here waits for that on each lookup: narc doctor.", host, roundDur(LookupTime), silent)
	}
	return l
}

func noAddress(host string, err error) Layer {
	l := Layer{Name: LayerDNS, Subject: host, Status: Broken}
	title := host + " does not resolve"
	var dnsErr *net.DNSError
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &dnsErr) && dnsErr.IsTimeout) {
		// Silence is not "there is no such name".
		title = "no DNS server answered for " + host
		l.Verdict = fmt.Sprintf("no DNS server answered for %s. this is DNS — the service may be perfectly fine.", host)
	} else if dnsErr != nil && !dnsErr.IsNotFound {
		// Nor is a server that is not there, or one that fails: neither has said
		// anything about the name (F168).
		title = "the DNS servers could not be asked for " + host
		if strings.Contains(dnsErr.Err, "misbehaving") {
			title = "the DNS servers failed to look up " + host
		}
		l.Verdict = title + ". this is DNS — whether the name exists is not known, and the service may be perfectly fine."
	}
	f := doctor.NewFinding(doctor.Critical, "dns", title,
		"check the name, then the resolvers: narc doctor; cat /etc/resolv.conf")
	if err != nil {
		f = f.WithDetail("%v", err)
	}
	l.Finding = &f
	return l
}

func resolved(host, detail string, took time.Duration) Layer {
	l := Layer{Name: LayerDNS, Subject: host, Status: OK, Detail: detail}
	if took < slowLookup {
		return l
	}
	f := doctor.NewFinding(doctor.Warning, "dns",
		fmt.Sprintf("looking the name up took %s", roundDur(took)),
		"a DNS server in /etc/resolv.conf is likely dead, and the next one is asked only after a wait: narc doctor names it")
	l.Status, l.Finding = Degraded, &f
	l.Verdict = fmt.Sprintf("looking %s up took %s, and every program here waits for that before it connects.",
		host, roundDur(took))
	return l
}

// expired is true once the time for the whole walk is over. The deadline is
// compared as well: a dialer keeps its own clock, and gives up a moment before
// ctx.Err() says why.
func expired(ctx context.Context) bool {
	end, ok := ctx.Deadline()
	return ctx.Err() != nil || (ok && !time.Now().Before(end))
}

// outOfTime is the layer that --timeout cut off. Silence from a probe that was
// not given its time says nothing about the network (F117).
func (w *walk) outOfTime(name, what string) Layer {
	w.report.ranOut = true
	return Layer{Name: name, Subject: "—", Status: Skipped, Detail: what + " when narc's time ran out"}
}

// ---- L3 / L4 ---------------------------------------------------------------

// evidence is everything measured about getting to the target, before any of it
// is interpreted. Gathering and judging are kept apart because the judging is
// the part that has to be right, and it is worth testing on its own.
type evidence struct {
	icmpOK        bool
	icmpAvailable bool
	rtt           time.Duration
	loss          float64

	tcpOpen     bool
	tcpRefused  bool // a refusal is an *answer*: the host is up, nothing is listening
	tcpElapsed  time.Duration
	tcpErr      error
	unsent      error // why this machine could not try the port, or the common ones
	openPorts   []int // when no port was named: which of the common set answered
	portScanned bool
	cut         bool // the walk's time ran out before the port had its full wait

	// mtu is the path-MTU measurement. It is the only evidence here that a
	// successful handshake cannot vouch for: a blackholed path completes the
	// three-way handshake (small packets) and then swallows every full-size
	// segment, so every other signal in this struct says "healthy" while the
	// connection hangs.
	mtu       path.MTU
	mtuErr    error // why the MTU probe did not run, when it did not
	mtuProbed bool
}

func (w *walk) gather(ctx context.Context, ip string) evidence {
	var (
		ev evidence
		wg group.Group
		// A probe that narc failed to send says nothing about the host.
		pingErr, portErr error
	)
	ev.icmpAvailable = platform.ICMPAvailable()

	wg.Go(func() { ev.icmpOK, ev.rtt, ev.loss, pingErr = pingOnce(ctx, ip) })

	wg.Go(func() {
		if w.target.Port == 0 {
			ev.openPorts, portErr = commonPorts(ctx, ip)
			ev.portScanned = true
			ev.cut = expired(ctx)
			return
		}
		ev.tcpOpen, ev.tcpRefused, ev.tcpElapsed, ev.tcpErr = dialTCP(ctx, ip, w.target.Port)
		ev.cut = !ev.tcpOpen && !ev.tcpRefused && expired(ctx)
	})

	if !w.opts.NoPath {
		wg.Go(func() {
			defer func() { // a probe failure must not take the walk down
				if p := recover(); p != nil {
					ev.mtuErr = errProbeFailed
				}
			}()
			o := path.DefaultOptions()
			o.SkipHops = true // hops are only walked if L3 turns out to be broken
			o.ProbeTimeout = 700 * time.Millisecond
			m, err := path.ProbeMTU(ctx, ip, o)
			ev.mtuErr = err
			if err == nil {
				ev.mtu, ev.mtuProbed = m, m.Probed
			}
		})
	}
	wg.Wait()
	ev.unsent = scan.NotSent(errors.Join(ev.tcpErr, portErr))
	if pingErr != nil || portErr != nil {
		ev.icmpAvailable = ev.icmpOK
	}
	return ev
}

// pingOnce reuses the sweep engine against a single address so ICMP behaves
// exactly as it does in `narc subnet` — same privilege handling, same interval
// arithmetic, same cancellation.
func pingOnce(ctx context.Context, ip string) (ok bool, rtt time.Duration, loss float64, err error) {
	o := scan.DefaultOptions()
	o.Ports = nil // liveness only; the TCP half is measured separately
	o.ResolveNames = false
	o.Timeout = 1500 * time.Millisecond
	o.Privileged = os.Geteuid() == 0

	sc, err := scan.New(ip, o)
	if err != nil {
		return false, 0, 100, err
	}
	var h scan.Host
	for got := range sc.Run(ctx) {
		h = got
	}
	return h.ICMP, h.RTT, h.Loss, sc.Err()
}

// dialTCP makes one connection attempt and times it. The distinction that
// matters is refused-vs-timeout: a refusal proves the host is up and reachable
// and that nothing is listening, which is a different incident from a packet
// that vanished.
func dialTCP(ctx context.Context, ip string, port int) (open, refused bool, elapsed time.Duration, err error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	elapsed = time.Since(start)
	if err == nil {
		_ = c.Close()
		return true, false, elapsed, nil
	}
	return false, errors.Is(err, syscall.ECONNREFUSED), elapsed, err
}

func commonPorts(ctx context.Context, ip string) ([]int, error) {
	o := scan.DefaultOptions()
	o.Ping = false
	o.ResolveNames = false
	sc, err := scan.New(ip, o)
	if err != nil {
		return nil, err
	}
	var open []int
	for h := range sc.Run(ctx) {
		open = append(open, h.OpenPorts...)
	}
	sort.Ints(open)
	return open, sc.Err()
}

// errProbeFailed stands for a panic in a probe.
var errProbeFailed = errors.New("the probe failed inside narc")

const notPast = "not reached — narc could not check the layers before it"

func noMeans(err error) string {
	return fmt.Sprintf("this machine had no means to (%v), so silence proves nothing", err)
}

const cutDetail = "no answer yet when narc's time ran out"

// classify turns evidence into the L3 and L4 rows. This is the diagnostic core,
// and the whole reason `why` can claim to name a layer:
//
//   - A completed TCP handshake *proves* L3, whatever ICMP did. Packets went
//     there and came back.
//   - A refusal proves it too, and additionally proves the host is up — so the
//     problem is the service, not the network.
//   - A silent port with ICMP answering means the host is fine and the port is
//     filtered — a firewall, not a dead box.
//   - A silent port with silent ICMP means the host is unreachable, *but only if
//     narc could send ICMP at all*. If it couldn't, narc cannot tell "filtered"
//     from "down" and must say so instead of guessing. Guessing here is exactly
//     the false CRITICAL that gets a diagnostic tool uninstalled.
func classify(ev evidence, port int) (l3, l4 Layer) {
	l3 = Layer{Name: LayerL3, Subject: "reachability"}
	l4 = Layer{Name: LayerL4, Subject: portSubject(port)}

	rttDetail := func() string {
		return fmt.Sprintf("%s, %.0f%% loss", doctor.FineRTT(ev.rtt), ev.loss)
	}

	// No port named: L3 stands alone and L4 reports what is listening.
	if ev.portScanned {
		switch {
		case ev.icmpOK:
			l3.Status, l3.Detail = OK, rttDetail()
		case len(ev.openPorts) > 0:
			l3.Status, l3.Detail = OK, "no ICMP reply, but TCP got through — pings are filtered, the host is not"
			if !ev.icmpAvailable {
				l3.Detail = "TCP got through; narc can't send pings here, so none was tried"
			}
		case ev.unsent != nil:
			l3.Status, l3.Detail = Skipped, "not every probe was sent: "+noMeans(ev.unsent)
		case ev.cut:
			l3.Status, l3.Detail = Skipped, cutDetail
		case !ev.icmpAvailable:
			l3.Status = Skipped
			l3.Detail = "narc can't send ICMP here and no common port answered, so silence proves nothing (`narc caps`)"
		default:
			f := doctor.NewFinding(doctor.Critical, "route",
				"host is not answering ICMP or any common TCP port",
				"check the address, then the path: ip route get <ip>; narc doctor")
			l3.Status, l3.Finding = Broken, &f
		}
		if l3.Status == Broken || l3.Status == Skipped {
			l4.Status = Unreached
			if l3.Status == Skipped {
				l4.Detail = notPast
			}
			return l3, l4
		}
		if len(ev.openPorts) == 0 && ev.unsent != nil {
			l4.Status, l4.Detail = Skipped, "common ports not tried: "+noMeans(ev.unsent)
			return l3, l4
		}
		if len(ev.openPorts) == 0 && ev.cut {
			l4.Status, l4.Detail = Skipped, cutDetail
			return l3, l4
		}
		if len(ev.openPorts) == 0 {
			l4.Status = OK
			l4.Detail = "no common port is open — name the one you care about for the service layers"
			return l3, l4
		}
		l4.Status = OK
		l4.Detail = "open: " + intsCSV(ev.openPorts)
		if ev.cut {
			l4.Detail += " · narc's time ran out before it had tried every common port"
		}
		return l3, l4
	}

	switch {
	case ev.tcpOpen:
		l4.Status = OK
		l4.Detail = fmt.Sprintf("open, %s handshake", doctor.FineRTT(ev.tcpElapsed))
		if ev.icmpOK {
			l3.Status, l3.Detail = OK, rttDetail()
		} else {
			l3.Status = OK
			l3.Detail = "no ICMP reply, but the TCP handshake completed — pings are filtered, the path is not"
			if !ev.icmpAvailable {
				l3.Detail = "the TCP handshake completed; narc can't send pings here, so none was tried"
			}
		}

	case ev.tcpRefused:
		// The host answered, in the most definitive way available.
		l3.Status = OK
		l3.Detail = "connection refused — the host is up and reachable"
		if ev.icmpOK {
			l3.Detail = rttDetail() + ", and the port refused — the host is up"
		}
		f := doctor.NewFinding(doctor.Critical, "port",
			fmt.Sprintf("nothing is listening on %s", portSubject(port)),
			fmt.Sprintf("start the service, or check it bound the port you expect: ss -lntp | grep :%d", port))
		l4.Status, l4.Finding = Broken, &f
		l4.Verdict = fmt.Sprintf("the host is up and answering, but nothing is listening on %s. "+
			"this is the service, not the network and not a firewall — a firewall would have dropped the packet, "+
			"and this one was refused.", portSubject(port))

	case ev.unsent != nil:
		l3.Status, l3.Detail = Skipped, "not reached: "+noMeans(ev.unsent)
		if ev.icmpOK {
			l3.Status, l3.Detail = OK, rttDetail()
		}
		l4.Status, l4.Detail = Skipped, "not tried: "+noMeans(ev.unsent)

	case ev.cut:
		// Before every reading of silence below: the port was not given the
		// time in which silence means something.
		l3.Status, l3.Detail = Skipped, cutDetail
		if ev.icmpOK {
			l3.Status, l3.Detail = OK, rttDetail()
		}
		l4.Status, l4.Detail = Skipped, cutDetail

	case ev.icmpOK:
		l3.Status, l3.Detail = OK, rttDetail()
		f := doctor.NewFinding(doctor.Critical, "port",
			fmt.Sprintf("%s is filtered — the host answers ICMP but the port never replies", portSubject(port)),
			fmt.Sprintf("check that the firewalls on the way and on the host allow %d inbound; on the host, see that the service is not stuck: ss -lnt 'sport = :%d' (a Recv-Q above the Send-Q is a full queue)", port, port))
		l4.Status, l4.Finding = Broken, &f
		l4.Verdict = fmt.Sprintf("the host is up and answering pings, but %s is being dropped. "+
			"that is a firewall, or a service so stuck that its queue is full — a stopped service would have refused the connection, "+
			"not swallowed it.", portSubject(port))

	case !ev.icmpAvailable:
		// narc could not ask the one question that separates the two cases.
		l3.Status = Skipped
		l3.Detail = "narc can't send ICMP here, so an unanswered probe means nothing (`narc caps`)"
		f := doctor.NewFinding(doctor.Warning, "port",
			fmt.Sprintf("%s did not answer, and narc can't tell filtered from unreachable", portSubject(port)),
			"re-run with sudo so narc can use ICMP to separate 'host down' from 'port blocked'")
		l4.Status, l4.Finding = Broken, &f
		l4.Verdict = fmt.Sprintf("%s didn't answer — but narc couldn't send ICMP here, "+
			"so it cannot tell you whether the host is down or the port is blocked. "+
			"re-run with sudo and it will.", portSubject(port))

	default:
		f := doctor.NewFinding(doctor.Critical, "route",
			"host is not answering ICMP, and the port is silent too",
			"check the address, then the path: ip route get <ip>; narc doctor")
		l3.Status, l3.Finding = Broken, &f
		l4.Status = Unreached
	}

	// No amount of successful small-packet traffic can rule a blackhole out — a
	// completed handshake and even a refusal both travel in packets small enough
	// to survive it. So this overrides an otherwise-healthy L3. It is a warning:
	// large pings alone are also what many firewalls drop. See confirmBlackhole.
	if ev.mtuProbed && ev.mtu.Blackhole && l3.Status == OK {
		f := doctor.NewFinding(doctor.Warning, "route",
			fmt.Sprintf("pings over %d bytes vanish: an MTU blackhole, or a filter for large pings", ev.mtu.Measured),
			ev.mtu.Remedy())
		l3.Status, l3.Finding = Degraded, &f
		l3.Verdict = fmt.Sprintf("the host is up, but pings over %d bytes to it vanish. either the path drops every large "+
			"packet, and then large transfers hang, or something drops only large pings, and then nothing is wrong. "+
			"copy a large file over TCP to tell.", ev.mtu.Measured)
	}
	return l3, l4
}

// tcpHeaders is the least that IP and TCP add to a segment.
const tcpHeaders = 40

// confirmBlackhole weighs large pings that vanish together with a service that
// stalled. A hole in what TCP received proves the blackhole: small segments came
// through and the full-size ones before them did not. A segment over the limit
// clears the way from there, which is the one that a stalled answer takes. Silence alone is as well
// what a stuck service does behind a firewall that drops large pings, and that
// was called a blackhole, "not the service" (F162): both causes are named then.
func (w *walk) confirmBlackhole(ev evidence, tcp arrived) (either bool) {
	l := w.report.layer(LayerL3)
	if l == nil || l.Status != Degraded || !ev.mtuProbed || !ev.mtu.Blackhole {
		return false
	}
	if tcp.largest+tcpHeaders > ev.mtu.Measured {
		l.Status, l.Finding, l.Verdict = OK, nil, ""
		l.Extra = append(l.Extra, doctor.NewFinding(doctor.Info, "route",
			fmt.Sprintf("pings over %d bytes vanish, and larger TCP packets from there arrive: a filter for large pings, or only large packets to there are dropped", ev.mtu.Measured),
			"what you receive is fine; try a large upload, and if it hangs, "+ev.mtu.Clamp()))
		w.emit()
		return false
	}
	if tcp.hole {
		*l = blackholeLayer(*l, ev.mtu)
		w.emit()
		return false
	}
	f := doctor.NewFinding(doctor.Warning, "route",
		fmt.Sprintf("pings over %d bytes vanish, and the service stalls: an MTU blackhole, or a filter for large pings and a stuck service", ev.mtu.Measured),
		"ask the service on that host itself. if it answers there, the path is at fault: "+ev.mtu.Clamp())
	l.Finding = &f
	l.Verdict = fmt.Sprintf("the port accepts connections and then the service stalls, and pings over %d bytes vanish. "+
		"either the path drops every large packet (an MTU blackhole), or the service is stuck and a firewall drops large pings. "+
		"ask it on that host itself: if it answers there, it is the path.", ev.mtu.Measured)
	w.emit()
	return true
}

// blamePath takes back a layer's claim that the network is fine, when L3 holds
// that the path may be the cause.
func (l *Layer) blamePath() {
	if l == nil || l.Finding == nil || l.Status != Degraded {
		return
	}
	f := doctor.NewFinding(doctor.Warning, l.Finding.Area, l.Finding.Title, "the path or the service: the L3 row says how to tell")
	l.Finding, l.Verdict = &f, ""
}

// blackholeLayer turns a measured PMTU blackhole into the L3 verdict.
//
// Broken rather than Degraded, deliberately. The handshake works and small
// requests work, so it is tempting to call this "degraded" — but any response
// larger than the path MTU hangs forever, which is an outage with an unusually
// baffling presentation. Naming it is the entire reason `narc path` exists.
func blackholeLayer(l Layer, m path.MTU) Layer {
	f := doctor.NewFinding(doctor.Critical, "route",
		fmt.Sprintf("the path silently drops packets over %d bytes", m.Measured),
		m.Clamp(),
	).WithDetail("pings above that size vanish, and so does what TCP sends")
	l.Status, l.Finding = Broken, &f
	l.Detail = ""
	l.Verdict = fmt.Sprintf("the host is up and the port accepts connections, but the path between "+
		"here and there silently drops anything over %d bytes. small requests work and large ones "+
		"hang forever — this is an MTU blackhole, not the service.", m.Measured)
	return l
}

// mtuUnread words why the path MTU was not measured. Any reason it did not know
// was "no ICMP socket" (F154).
func mtuUnread(err error, icmp bool) string {
	switch {
	case !icmp:
		return "no ICMP socket"
	case errors.Is(err, path.ErrNoEcho):
		return "no echo reply"
	case errors.Is(err, path.ErrLossy):
		return "too many packets are lost"
	case err == nil:
		return "no result"
	}
	return err.Error()
}

func portSubject(port int) string {
	if port == 0 {
		return "common ports"
	}
	return "tcp/" + strconv.Itoa(port)
}

// confirmTLSPort gives 443 a second, longer chance when the common-port scan
// saw 80 open and 443 not. The scan allows each port 700 ms; a TLS front end
// that is slow to accept missed it, the walk then fell back to 80, got
// "301 → https://…", and called a site with an expired certificate healthy —
// the false all-clear F45 exists to remove (seen on expired.badssl.com, whose
// handshake took 1.2–2.2 s). A refusal answers at once; a filtered 443 costs
// up to two seconds, and only on a host that serves plain HTTP.
func (w *walk) confirmTLSPort(ctx context.Context, ip string, ev *evidence) {
	if webPort(ev.openPorts) != 80 {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if open, _, _, _ := dialTCP(cctx, ip, 443); open {
		ev.openPorts = append(ev.openPorts, 443)
		sort.Ints(ev.openPorts)
	}
}

// webPort is the port a portless walk assumes: 443 when it is open, else 80,
// else none. Only these two — a target typed without a port is a website far
// more often than anything else, and these are the ports a browser would use.
// Anything else (8080, 22, 5432) is left for the user to name, because walking
// a service they didn't ask about would put words in the verdict.
func webPort(open []int) int {
	has := func(p int) bool {
		for _, o := range open {
			if o == p {
				return true
			}
		}
		return false
	}
	switch {
	case has(443):
		return 443
	case has(80):
		return 80
	}
	return 0
}

func intsCSV(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ",")
}

// ---- TLS -------------------------------------------------------------------

// probeTLS reads the certificate hostdetail already fetched. A port that isn't
// TLS simply produced no cert, which is n/a rather than a failure — narc probes
// blind precisely so it finds TLS on non-standard ports.
//
// Two separate questions are answered here, and they used to be one. "Has it
// expired" is a date comparison. "Would a client accept it" is verification:
// right name, trusted issuer, complete chain. narc used to print "valid" on the
// strength of the first alone, and — because it sent no SNI — often about a
// certificate no real client is ever shown.
func (w *walk) probeTLS(det *hostdetail.Report) Layer {
	l := Layer{Name: LayerTLS, Subject: portSubject(w.port)}
	if tlsUnread(det, w.port) {
		// Out of time is not "not TLS". This was a false all-clear: a slow
		// server's expired certificate, reported as a plain-text port and a
		// healthy walk.
		l.Status, l.Subject = Skipped, "—"
		l.Detail = "the TLS handshake did not finish in time — the certificate was not read; the server is slow to answer, so try again or raise --timeout"
		if conventionalTLSPort(w.port) {
			w.hungHandshake(&l)
		}
		return l
	}
	if len(det.Certs) == 0 {
		if hostdetail.IsOT(w.port) {
			l.Status, l.Subject = NA, "—"
			l.Detail = "not asked: narc sends nothing to an industrial port"
			return l
		}
		switch failed, alert := tlsFailureOf(det, w.port); {
		case failed == tlsRefused && alert == "no application protocol":
			// narc offers the web's protocols. A server for something else, such
			// as DNS over TLS, is right to refuse them.
			l.Status, l.Subject = Skipped, "—"
			l.Detail = "speaks TLS, but for no protocol narc offers — the certificate was not read"
			return l
		case failed == tlsRefused && w.target.IsAddr:
			l.Status, l.Subject = Skipped, "—"
			l.Detail = "refused a handshake by address (" + alert + "): servers that host many sites want a name (SNI) — ask by hostname"
			return l
		case failed == tlsRefused && noCommonCipher(alert):
			l.Status, l.Subject = Skipped, "—"
			l.Detail = "refused narc's handshake (" + alert + "), as a server does that wants a cipher narc does not offer — the certificate was not read"
			return l
		case failed == tlsBroken:
			w.brokenHandshake(&l, alert)
			return l
		case failed == tlsUnreadable:
			l.Status, l.Subject = Skipped, "—"
			l.Detail = w.failedWords(failed, alert) + " — the certificate was not checked"
			return l
		case failed == tlsRefused:
			w.failedHandshake(&l, w.failedWords(failed, alert))
			return l
		case failed == tlsClosed && conventionalTLSPort(w.port) && !w.target.IsAddr:
			l.Status, l.Subject = Skipped, "—"
			l.Detail = w.failedWords(failed, alert) + " — the certificate was not read"
			return l
		}
		if w.target.IsAddr && conventionalTLSPort(w.port) {
			// Reached by address, narc sends no SNI, and a server hosting many
			// names — every CDN — refuses a handshake that does not say which
			// one it wants. "not TLS" would be a confident wrong answer about
			// a port that almost certainly is.
			l.Status, l.Subject = Skipped, "—"
			l.Detail = "no handshake by address: no name (SNI) to send, and servers that host many sites refuse that — ask by hostname"
			return l
		}
		l.Status, l.Subject, l.Detail = NA, "—", "not TLS"
		return l
	}
	c := det.Certs[0]
	days := c.DaysLeft()
	l.Subject = c.Subject
	if l.Subject == "" {
		l.Subject = "certificate"
	}
	host := w.target.Host

	switch {
	case days < 0:
		f := doctor.NewFinding(doctor.Critical, "tls",
			fmt.Sprintf("the certificate expired %s ago", c.ExpiredFor()),
			"renew it — every verifying client is already failing").
			WithDetail("issuer %q, expired %s", c.Issuer, c.NotAfter.Format("2006-01-02"))
		l.Status, l.Finding = Broken, &f

	case c.Trust == hostdetail.TrustNameMismatch && !w.target.IsAddr:
		// Only a verdict when the user gave a name. Reached by address, the
		// server never learned which site was wanted, so a certificate for some
		// other name is the expected answer rather than a fault.
		f := doctor.NewFinding(doctor.Critical, "tls",
			fmt.Sprintf("the certificate is for %s, not %s", certNames(c), host),
			fmt.Sprintf("serve a certificate whose names include %s — every verifying client is refusing this one", host)).
			WithDetail("issuer %q", c.Issuer)
		l.Status, l.Finding = Broken, &f
		l.Verdict = fmt.Sprintf("the network and the port are fine. %s is presenting a certificate for %s, "+
			"so every client that checks the name refuses it.", w.report.Target, certNames(c))

	case c.Trust == hostdetail.TrustExpired:
		f := doctor.NewFinding(doctor.Critical, "tls",
			"a certificate in the chain has expired",
			"replace the intermediate the server sends — the leaf is in date, the chain above it is not").
			WithDetail("issuer %q", c.Issuer)
		l.Status, l.Finding = Broken, &f

	case c.Trust == hostdetail.TrustUnknownAuthority:
		// Degraded, not broken: a private CA is a legitimate setup and its
		// clients have the root narc lacks. But a public site that forgot its
		// intermediate looks identical from here, and that one is an outage for
		// every client without a cached copy — so it is said, with both readings.
		title := fmt.Sprintf("this host does not trust the issuer %q", c.Issuer)
		remedy := "if that is your private CA, clients need its root installed; otherwise the server is not sending its intermediate — fix the chain file"
		if c.ChainLen == 1 {
			title = fmt.Sprintf("the server sent only its own certificate, and this host does not trust the issuer %q", c.Issuer)
			remedy = "configure the server with the full chain (leaf + intermediate) — clients without the intermediate cached are failing"
		}
		f := doctor.NewFinding(doctor.Warning, "tls", title, remedy)
		l.Status, l.Finding = Degraded, &f

	case days < 7:
		f := doctor.NewFinding(doctor.Critical, "tls",
			fmt.Sprintf("the certificate expires in %d days", days),
			"renew now — this becomes an outage on "+c.NotAfter.Format("2006-01-02"))
		l.Status, l.Finding = Degraded, &f
	case days < 30:
		f := doctor.NewFinding(doctor.Warning, "tls",
			fmt.Sprintf("the certificate expires in %d days", days),
			"schedule renewal before "+c.NotAfter.Format("2006-01-02"))
		l.Status, l.Finding = Degraded, &f
	default:
		l.Status = OK
		l.Detail = tlsDetail(c, days, w.target.IsAddr)
	}
	return l
}

// tlsDetail words a working TLS layer, claiming exactly what was established.
// "trusted" is only said when verification passed; anything less says which
// part was and was not checked.
func tlsDetail(c hostdetail.Cert, days int, byAddr bool) string {
	expiry := fmt.Sprintf("%d more days", days)
	var d string
	switch c.Trust {
	case hostdetail.TrustOK:
		covers := "covers the name"
		if byAddr {
			covers = "covers this address"
		}
		return fmt.Sprintf("trusted, %s, %s, issuer %q", covers, expiry, c.Issuer)
	case hostdetail.TrustSelfSigned:
		d = fmt.Sprintf("self-signed — no client trusts it without being told to · in date for %s", expiry)
	case hostdetail.TrustNameMismatch:
		// Only reachable for an address target; see probeTLS.
		return fmt.Sprintf("in date for %s, issuer %q · the server's default certificate "+
			"(no SNI is sent for an address), and it is not for this address", expiry, c.Issuer)
	case hostdetail.TrustInvalid:
		d = fmt.Sprintf("in date for %s, issuer %q · failed verification: %s", expiry, c.Issuer, plain.Cut(c.TrustErr, 60))
	default:
		d = fmt.Sprintf("in date for %s, issuer %q · not verified", expiry, c.Issuer)
	}
	if byAddr && !c.SNI {
		d += " · the server's default certificate (no SNI is sent for an address)"
	}
	return d
}

// certNames is the short list of names a certificate is actually for.
func certNames(c hostdetail.Cert) string {
	names := c.SANs
	if len(names) == 0 {
		return c.Subject
	}
	if len(names) > 3 {
		return strings.Join(names[:3], ", ") + fmt.Sprintf(" (+%d more)", len(names)-3)
	}
	return strings.Join(names, ", ")
}

// ---- APP -------------------------------------------------------------------

// probeApp reports what is actually answering on the port. An open socket with
// nothing behind it — a wedged listener whose accept loop has stopped — looks
// identical to a healthy service from L4, and is a real and confusing failure.
func (w *walk) probeApp(det *hostdetail.Report) Layer {
	l := Layer{Name: LayerApp, Subject: "—"}
	if len(det.Services) == 0 {
		l.Status = Skipped
		l.Detail = "narc couldn't identify the service"
		return l
	}
	s := det.Services[0]
	name := strings.TrimSpace(strings.Join([]string{s.Product, s.Version}, " "))
	if name == "" {
		name = s.Name
	}
	if name == "" || name == "unknown" {
		name = "unidentified service"
	}
	l.Subject = name

	switch {
	case len(det.Certs) > 0 && det.Certs[0].RefusedWithoutClientCert:
		l.Status, l.Detail = Skipped, "the server wants a client certificate, and narc has none to show"
	case len(det.Certs) > 0 && det.Certs[0].BrokeOff != "":
		f := doctor.NewFinding(doctor.Warning, "app",
			"the TLS handshake broke off after the server asked for a client certificate: "+plain.Cut(det.Certs[0].BrokeOff, 60),
			"try with a certificate that it accepts; if that fails as well, check the server's TLS log")
		l.Status, l.Finding = Degraded, &f
		l.Verdict = fmt.Sprintf("%s sends its certificate, asks for one from the client, and then ends the TLS handshake. "+
			"it may insist on a client certificate, which narc does not have, or its TLS is broken.", w.report.Target)
	case s.State == "open" && s.HTTPStatus >= 502 && s.HTTPStatus <= 504:
		// A gateway-class status is a web server saying, in so many words, that
		// the thing behind it is not answering. Every layer narc walked to get
		// here is healthy, which is exactly why it is worth a verdict: this is
		// the outage that gets blamed on the network.
		f := doctor.NewFinding(doctor.Critical, "app",
			fmt.Sprintf("the server answers %s", s.Banner),
			"the proxy is up and the application behind it is not — check the upstream service and its logs, not the network")
		l.Status, l.Finding, l.Detail = Broken, &f, s.Banner
		l.Verdict = fmt.Sprintf("the network, the port and TLS are fine, and %s is answering — with %s. "+
			"the web server is up; the application behind it is not.", w.report.Target, s.Banner)
	case s.State == "open" && s.HTTPStatus == http.StatusNotImplemented:
		// It does not know HEAD, which is no fault. The GET that follows is
		// what judges it (F155).
		l.Status, l.Detail = OK, "answering, though not to HEAD requests"
	case s.State == "open" && s.HTTPStatus >= 500:
		f := doctor.NewFinding(doctor.Warning, "app",
			fmt.Sprintf("the server answers %s to a request for /", s.Banner),
			"check the application's own logs — it is reachable and it is erroring")
		l.Status, l.Finding, l.Detail = Degraded, &f, s.Banner
	case s.State == "open" && s.Banner != "":
		l.Status, l.Detail = OK, "answering: "+plain.Cut(s.Banner, 60)
	case s.State == "open" && s.Banner == "" && len(det.Certs) > 0 && det.Certs[0].Err == "" &&
		(hostdetail.ClientFirst(w.port) || s.Name == "tls" || s.Name == "unknown"):
		// The handshake is no sign that the application behind it is alive.
		l.Status, l.Detail = Skipped, "completes the TLS handshake, and gave no answer to narc's request inside it"
	case s.State == "open" && s.Source != "port":
		l.Status, l.Detail = OK, "accepting connections"
	case s.State == "open" && hostdetail.IsOT(w.port):
		l.Status, l.Detail = Skipped, "accepting connections; narc sends nothing to an industrial port"
	case s.State == "open" && hostdetail.ClientFirst(w.port):
		// The kernel completes the handshake for a process that never accepts, so
		// an open port is no sign of life (F145).
		f := doctor.NewFinding(doctor.Warning, "app",
			fmt.Sprintf("%s accepts connections and answers nothing", portSubject(w.port)),
			fmt.Sprintf("on that host, see if the process is stuck: ss -lnt 'sport = :%d' (a Recv-Q that stays above 0 means it does not accept), then its log", w.port))
		l.Status, l.Finding = Degraded, &f
		l.Verdict = fmt.Sprintf("the network is fine and %s accepts connections, but the service there gave no answer to narc's request. "+
			"a process that is stuck looks like this, because the kernel accepts for it.", w.report.Target)
	case s.State == "open":
		// Also what a protocol looks like that narc does not speak.
		l.Status, l.Detail = Skipped, "accepting connections, and silent to every question narc has: stuck, or a protocol narc does not know"
	default:
		// L4 has already completed a handshake on this port — probeApp doesn't
		// run otherwise — so a probe that then finds it not-open is two
		// observations disagreeing, not a verdict. Surface that rather than
		// silently trusting either one.
		l.Status = Skipped
		l.Detail = fmt.Sprintf("narc's second connection found the port %s though its first succeeded", s.State)
	}
	if s.State == "open" && s.Source == "port" && s.Name != "" && s.Name != "unknown" {
		// Nothing identified it; the name is only what usually lives on this
		// port. Say so rather than let a guess read as an observation.
		l.Detail = strings.TrimPrefix(l.Detail+" · not identified, named from the port number", " · ")
	}
	return l
}

// ---- DEP -------------------------------------------------------------------

// probeDep folds the target's own health in, when the target *is* a database and
// narc was given credentials for it. This is where `db` earns its place inside
// one binary: "the network is fine, the database is blocked" cannot be said by a
// tool that only knows one of those layers.
func (w *walk) probeDep(ctx context.Context, ip string, det *hostdetail.Report) Layer {
	l := Layer{Name: LayerDep}

	dsnH, dsnP, haveDSN := dsnHostPort(w.opts.DSN)
	// The DSN pointing at exactly this host and port is the user saying "this is
	// that database", and it beats every heuristic — which is what makes a
	// Postgres on 6432 (pgbouncer) or a forwarded 55432 work at all.
	pointedHere := haveDSN && dsnP == w.port && sameHost(dsnH, w.target.Host, ip)

	engine, isDB := databaseEngine(w.port, det)
	if !isDB && pointedHere {
		if e, err := db.ParseEngine(db.EngineFromDSN(w.opts.DSN)); err == nil {
			engine, isDB = e, true
		}
	}
	if !isDB {
		l.Status, l.Subject, l.Detail = NA, "—", "not a database port"
		if w.opts.DSN != "" && haveDSN {
			at := dsnH
			if dsnP != 0 { // a SQL Server instance without a port has none to show
				at = net.JoinHostPort(dsnH, strconv.Itoa(dsnP))
			}
			l.Detail = fmt.Sprintf("not a database port ($NARC_DSN points at %s)", at)
		}
		return l
	}
	l.Subject = string(engine) + " @ " + w.target.Host

	if engine == db.Oracle {
		l.Status = Skipped
		l.Detail = "narc can't look inside an Oracle database"
		return l
	}
	if w.opts.DSN == "" {
		l.Status = Skipped
		l.Detail = "set $NARC_DSN (or --dsn-file) to include database health in the verdict"
		return l
	}
	// Refuse to report a *different* server's health as this target's. Getting
	// this wrong would be the worst class of bug this command can have: a
	// confident, precise, wrong answer. The port is checked as well as the host,
	// because two engines on one box is normal.
	if !haveDSN {
		l.Status = Skipped
		l.Detail = "can't tell which server $NARC_DSN points at, so narc won't report its health as this one's"
		return l
	}
	if !sameHost(dsnH, w.target.Host, ip) {
		l.Status = Skipped
		l.Detail = fmt.Sprintf("$NARC_DSN points at %s, not %s — narc won't report another server's health here", dsnH, w.target.Host)
		return l
	}
	if name := db.UnportedInstance(w.opts.DSN); name != "" {
		l.Status = Skipped
		l.Detail = fmt.Sprintf("$NARC_DSN names the instance %s and no port, so narc can't tell if that is the server on %d — put its port in the DSN", name, w.port)
		return l
	}
	if dsnP != 0 && dsnP != w.port {
		l.Status = Skipped
		l.Detail = fmt.Sprintf("$NARC_DSN points at port %d, not %d — same host, different server", dsnP, w.port)
		return l
	}

	if f := w.opts.LoginRefused; f != nil {
		w.report.LoginRefused = f
		l.Status, l.Finding = Broken, f
		return l
	}
	c, err := db.Open(ctx, engine, w.opts.DSN, db.DefaultOptions())
	if err != nil && expired(ctx) {
		return w.outOfTime(LayerDep, "the database had not answered the login")
	}
	if err != nil {
		f := doctor.NewFinding(doctor.Critical, "database",
			"the port accepts TCP but the database refuses the connection",
			"check credentials, the database name, and whether it's in recovery: narc db "+string(engine)).
			WithDetail("%v", err) // already redacted by internal/db
		if x, ok := db.ExplainConnect(err, w.opts.DSN); ok {
			f = doctor.NewFinding(doctor.Critical, "database", x.What, x.Fix).WithDetail("%s", x.Detail)
			if x.LoginRefused {
				w.report.LoginRefused = &f
			}
		}
		l.Status, l.Finding = Broken, &f
		return l
	}
	defer c.Close()

	rep, err := c.Collect(ctx)
	if err != nil {
		l.Status = Skipped
		l.Detail = fmt.Sprintf("connected, but the health query failed: %v", err)
		return l
	}
	if len(rep.Flags) == 0 && rep.Blind() {
		l.Status = Skipped
		for _, g := range rep.NotChecked {
			if g.Blind {
				l.Detail = "connected; not checked: " + g.String()
			}
		}
		l.Extra = gapNotes(rep, false)
		return l
	}
	if len(rep.Flags) == 0 {
		l.Status = OK
		l.Detail = fmt.Sprintf("%s, %d sessions, no blocking", rep.Server, len(rep.Sessions))
		l.Extra = gapNotes(rep, true)
		return l
	}

	for _, flag := range rep.Flags {
		sev := doctor.Warning
		if rep.Blocks(flag) {
			sev = doctor.Critical
			l.Status = Broken
		} else if l.Status != Broken {
			l.Status = Degraded
		}
		f := doctor.NewFinding(sev, "database", flag, rep.Remedy(flag))
		if l.Finding == nil && sev == doctor.Critical {
			l.Finding = &f
		} else {
			l.Extra = append(l.Extra, f)
		}
	}
	if l.Finding == nil && len(l.Extra) > 0 {
		l.Finding, l.Extra = &l.Extra[0], l.Extra[1:]
	}
	l.Extra = append(l.Extra, gapNotes(rep, true)...)
	// Name the root of the lock graph outright — that's the line worth copying
	// out of the report, and it's the whole point of walking to this layer.
	if root, holding, cyclic := rootBlocker(rep.Blocking); root != 0 && l.Finding != nil {
		l.Finding.Remedy = fmt.Sprintf("pid %d is the root — inspect it first, then SELECT pg_cancel_backend(%d)", root, root)
		if engine != db.Postgres {
			l.Finding.Remedy = fmt.Sprintf("session %d is the root — inspect it before killing it: narc db %s --watch", root, engine)
		}
		l.Verdict = fmt.Sprintf("the network is fine and %s is accepting connections. "+
			"the database is blocked: pid %d is holding up %s.",
			w.target.String(), root, words.Count(holding, "session"))
		if cyclic {
			l.Finding.Remedy = fmt.Sprintf("sessions are blocking each other in a cycle (%d is one of them) — "+
				"this is a deadlock the engine hasn't broken; inspect before killing: narc db %s --watch", root, engine)
			l.Verdict = fmt.Sprintf("the network is fine and %s is accepting connections. "+
				"the database is deadlocked: %d sessions are waiting on each other in a cycle.",
				w.target.String(), holding)
		}
	}
	return l
}

// gapNotes lists what the database would not or could not tell, so that a layer
// that looks fine does not pass over it: a standby cut off from its primary was
// just "no blocking" here (F96). blind includes the hidden sessions.
func gapNotes(rep *db.Report, blind bool) []doctor.Finding {
	var out []doctor.Finding
	for _, g := range rep.NotChecked {
		if g.Blind && !blind {
			continue
		}
		fix := g.Fix
		if fix == "" {
			fix = "see the whole report: narc db " + string(rep.Engine)
		}
		out = append(out, doctor.NewFinding(doctor.Info, "database", "not checked: "+g.What+" ("+g.Why+")", fix))
	}
	return out
}

// rootBlocker finds the session at the head of the lock graph and how many
// sessions it is ultimately holding up.
//
// The naive answer — count the edges whose blocker is X — is wrong, and wrong in
// the direction that makes the report useless. A real pile-up serialises: 71
// blocks 73, 73 blocks 75 and 77, 75 blocks 77. Counting direct edges says 71 is
// "holding 1 session" when it is holding up all three and is the only one worth
// cancelling. So walk transitively from the pids nothing blocks.
//
// cyclic reports a graph with no root at all: every blocker is itself blocked.
// That is a deadlock the engine has not broken, which is a different remedy —
// there is no innocent root to spare.
func rootBlocker(chains []db.BlockingChain) (pid, holding int, cyclic bool) {
	if len(chains) == 0 {
		return 0, 0, false
	}
	blocks := map[int][]int{}
	isBlocked := map[int]bool{}
	for _, c := range chains {
		blocks[c.BlockerPID] = append(blocks[c.BlockerPID], c.BlockedPID)
		isBlocked[c.BlockedPID] = true
	}

	// reach counts distinct sessions downstream of start, guarding against the
	// cycles a deadlock produces.
	reach := func(start int) int {
		seen := map[int]bool{start: true}
		stack := []int{start}
		n := 0
		for len(stack) > 0 {
			cur := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			for _, next := range blocks[cur] {
				if seen[next] {
					continue
				}
				seen[next] = true
				n++
				stack = append(stack, next)
			}
		}
		return n
	}

	best, bestN := 0, -1
	for blocker := range blocks {
		if isBlocked[blocker] {
			continue // not a root: something is holding this one up too
		}
		if n := reach(blocker); n > bestN || (n == bestN && blocker < best) {
			best, bestN = blocker, n
		}
	}
	if best != 0 {
		return best, bestN, false
	}

	// No root: every blocker is blocked. Report the widest participant and say
	// what it really is.
	participants := map[int]bool{}
	for _, c := range chains {
		participants[c.BlockerPID] = true
		participants[c.BlockedPID] = true
	}
	for blocker := range blocks {
		if n := reach(blocker); n > bestN || (n == bestN && blocker < best) {
			best, bestN = blocker, n
		}
	}
	return best, len(participants), true
}

// dbPorts maps the well-known database ports to their engine.
var dbPorts = map[int]db.Engine{
	5432: db.Postgres, 3306: db.MySQL, 1433: db.MSSQL, 1521: db.Oracle,
}

// databaseEngine decides whether the target is a database, preferring what the
// service scan actually saw over the port number — a Postgres on 6432 (pgbouncer)
// or a MySQL on 3307 is common enough that the port alone is a poor witness.
func databaseEngine(port int, det *hostdetail.Report) (db.Engine, bool) {
	for _, s := range det.Services {
		hay := strings.ToLower(s.Name + " " + s.Product)
		switch {
		case strings.Contains(hay, "postgres"):
			return db.Postgres, true
		case strings.Contains(hay, "mysql"), strings.Contains(hay, "mariadb"):
			return db.MySQL, true
		case strings.Contains(hay, "ms-sql"), strings.Contains(hay, "sql server"):
			return db.MSSQL, true
		case strings.Contains(hay, "oracle"):
			return db.Oracle, true
		}
	}
	e, ok := dbPorts[port]
	return e, ok
}

// dsnHostPort is db.ServerAddr: `narc db` names the server it couldn't reach
// with the same parser the target-mismatch guard uses.
func dsnHostPort(dsn string) (host string, port int, ok bool) {
	host, port, ok = db.ServerAddr(dsn)
	if ok && port == 0 {
		// The driver will use the default, so that is the server it means.
		switch db.EngineFromDSN(dsn) {
		case "mysql", "mariadb":
			port = 3306
		case "sqlserver", "mssql":
			if db.UnportedInstance(dsn) == "" {
				port = 1433
			}
		}
	}
	return host, port, ok
}

// sameHost is deliberately generous: a DSN saying "localhost" while the target
// was typed as "127.0.0.1" is the same server, and refusing that would make the
// guard more annoying than useful.
func sameHost(dsnHost, targetHost, targetIP string) bool {
	norm := func(s string) string { return strings.ToLower(strings.Trim(strings.TrimSpace(s), "[]")) }
	d, t := norm(dsnHost), norm(targetHost)
	if d == t || d == norm(targetIP) {
		return true
	}
	loopback := func(s string) bool {
		if s == "localhost" || strings.HasPrefix(s, "/") { // a Unix socket

			return true
		}
		ip := net.ParseIP(s)
		return ip != nil && (ip.Equal(net.IPv4(127, 0, 0, 1)) || ip.Equal(net.IPv6loopback))
	}
	if loopback(d) && (loopback(t) || loopback(norm(targetIP))) {
		return true
	}
	// A short name against its own FQDN, in either direction. Two full names, or
	// two addresses, that only begin alike are two servers: 10.0.0.5 and
	// 10.9.9.9 passed as one (F112).
	if net.ParseIP(d) != nil || net.ParseIP(t) != nil {
		return false
	}
	dShort, _, dFull := strings.Cut(d, ".")
	tShort, _, tFull := strings.Cut(t, ".")
	return dShort != "" && dShort == tShort && dFull != tFull
}

// ---- SELF ------------------------------------------------------------------

// probeSelf counts what *this* host currently holds toward the target. It is the
// row no other single command produces: the far end can be perfectly healthy
// while this side has hundreds of sockets stuck against it, and that is a
// completely different fix from anything the layers above suggest.
func (w *walk) probeSelf(ctx context.Context, resolved <-chan string, dumped func()) Layer {
	l := Layer{Name: LayerSelf, Subject: "sockets from here"}

	co := conns.DefaultOptions()
	co.Dumped, co.OneLook = dumped, true
	c, err := conns.Local(co)
	if err != nil {
		l.Status, l.Detail = Skipped, fmt.Sprintf("socket inspection: %v", err)
		return l
	}
	defer c.Close()
	rep, err := c.Collect(ctx)
	if err != nil {
		l.Status, l.Detail = Skipped, fmt.Sprintf("socket inspection: %v", err)
		return l
	}

	// Match on the resolved IP. The table above was read before narc opened a
	// single connection of its own — run() waits for Dumped before L3 — which
	// is the point: it is a picture of what this host was doing to the target
	// before narc started asking.
	var ip string
	select {
	case ip = <-resolved:
	case <-ctx.Done():
		// Both can be ready, and select takes either: a leak was lost at random.
		select {
		case ip = <-resolved:
		default:
		}
	}
	if ip == "" {
		l.Status, l.Detail = Skipped, "the walk had no address to look for"
		return l
	}

	byState := map[string]int{}
	procs := map[string]int{}
	total, waiting := 0, 0
	ports := map[string]int{} // that SYNs go unanswered on
	self := os.Getpid()
	for _, s := range rep.Sockets {
		if s.RemoteAddr != ip {
			continue
		}
		if w.target.Port != 0 && s.RemotePort != w.target.Port {
			continue
		}
		if s.PID == self {
			continue // narc's own probes are not the host's behaviour
		}
		if orphanedClosing(s) {
			// Already closed by its application and now held by the kernel
			// alone, so narc's previous run's probes look exactly like
			// anyone's (BUG-10: "1 socket — 1 FIN_WAIT1" about narc's own
			// last connection). SELF judges what this host holds open;
			// TIME_WAIT pressure is conns' and doctor's to report.
			continue
		}
		if s.State == "CLOSE_WAIT" && s.PID == 0 && s.Inode == 0 {
			// Never accepted, so it is not a client's leak: something on this
			// host has stopped serving clients on the target (F163).
			waiting++
			continue
		}
		total++
		byState[s.State]++
		if s.State == "SYN_SENT" {
			ports[":"+strconv.Itoa(s.RemotePort)]++
		}
		if s.Process != "" {
			procs[fmt.Sprintf("%s(%d)", s.Process, s.PID)]++
		}
	}

	o := conns.DefaultOptions()
	if waiting >= o.CloseWait {
		f := doctor.NewFinding(doctor.Warning, "sockets",
			fmt.Sprintf("a service on this host is not accepting: %s from the target connected and gave up", words.Count(waiting, "client")),
			"narc conns names it")
		l.Status, l.Finding = Degraded, &f
	}
	if total == 0 {
		if l.Status != Degraded {
			l.Status, l.Detail = OK, "no open sockets from this host to the target"
		}
		return l
	}
	l.Detail = words.Count(total, "socket") + " — " + statesCSV(byState)
	if who := topProc(procs); who != "" {
		l.Detail += " · mostly " + who
	}

	switch {
	case byState["CLOSE_WAIT"] >= o.CloseWait:
		f := doctor.NewFinding(doctor.Critical, "sockets",
			fmt.Sprintf("this host has %d sockets to the target stuck in CLOSE_WAIT", byState["CLOSE_WAIT"]),
			"the far end closed and this side never called close() — restart the local client: "+
				restartHint(procs))
		l.Status, l.Finding, l.ownFault = Broken, &f, true
		l.Verdict = fmt.Sprintf("this host is leaking sockets to it — "+
			"%d stuck in CLOSE_WAIT. the bug is on this side.", byState["CLOSE_WAIT"])
	case byState["SYN_SENT"] >= o.SynSent:
		f := doctor.NewFinding(doctor.Critical, "sockets",
			fmt.Sprintf("%d connections to the target are stuck in SYN_SENT", byState["SYN_SENT"]),
			"this host's SYNs are not being answered — check the path and any firewall between here and there")
		l.Status, l.Finding = Broken, &f
		l.Verdict = fmt.Sprintf("%d connections from this host to %s get no answer, on %s. a firewall that drops them looks like this, "+
			"here, on the way or on that host, and so does a service there whose queue is full.", byState["SYN_SENT"], w.report.Target, topProc(ports))
	case l.Status != Degraded:
		l.Status = OK
	}
	return l
}

// orphanedClosing: a socket its application has closed, that no process owns.
// CLOSE_WAIT is not among them — that is the far end having closed while this
// side's process still holds the socket, which is the leak SELF exists to find.
func orphanedClosing(s conns.Socket) bool {
	switch s.State {
	case "TIME_WAIT":
		return true
	case "FIN_WAIT1", "FIN_WAIT2", "CLOSING", "LAST_ACK":
		return s.PID == 0
	}
	return false
}

func statesCSV(byState map[string]int) string {
	keys := make([]string, 0, len(byState))
	for k := range byState {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if byState[keys[i]] != byState[keys[j]] {
			return byState[keys[i]] > byState[keys[j]]
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%d %s", byState[k], k)
	}
	return strings.Join(parts, ", ")
}

func topProc(procs map[string]int) string {
	best, bestN := "", 0
	for p, n := range procs {
		if n > bestN || (n == bestN && p < best) {
			best, bestN = p, n
		}
	}
	return best
}

func restartHint(procs map[string]int) string {
	if who := topProc(procs); who != "" {
		return "restart " + who
	}
	return "restart the process holding them (`narc conns --flagged` names it)"
}

// conventionalTLSPort is a port that speaks TLS from the first byte by
// convention, so a failed handshake there is a failed handshake, not a
// plaintext service.
func conventionalTLSPort(p int) bool {
	switch p {
	case 443, 8443, 465, 563, 636, 853, 989, 990, 992, 993, 994, 995, 5061, 5671, 6443, 6697, 8883:
		return true
	}
	return false
}
