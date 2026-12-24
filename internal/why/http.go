package why

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/hostdetail"
	"github.com/Andrea-Hasanllari/narc/internal/plain"
)

// HTTP is one real request to the target, timed in the pieces people argue
// about. "It's slow" is the most common question asked of a web service, and the
// answer that ends the argument is the split: when the network part took 50 ms
// and the first byte took four seconds, the network is not the problem (F21).
type HTTP struct {
	URL      string `json:"url"`
	Status   int    `json:"status"`
	Proto    string `json:"proto"`              // "HTTP/1.1", "HTTP/2.0"
	Location string `json:"location,omitempty"` // a redirect's target, not followed

	// DNS is the DNS row's own lookup; the request itself is pinned to the
	// address the walk used, so it does not resolve again.
	DNS       time.Duration `json:"dns_ns"`
	Connect   time.Duration `json:"connect_ns"`
	TLS       time.Duration `json:"tls_ns"`        // 0 over plain HTTP
	FirstByte time.Duration `json:"first_byte_ns"` // request written → first response byte
	Transfer  time.Duration `json:"transfer_ns"`   // first byte → body read (capped)
	Bytes     int64         `json:"bytes"`
	// Truncated: narc stopped reading at maxBody. Transfer then times that
	// much, not the whole response.
	Truncated bool   `json:"truncated,omitempty"`
	Err       string `json:"err,omitempty"`

	unfinished bool          // the body was still open when narc's time ran out
	quiet      time.Duration // how long nothing had arrived by then
	stream     bool          // an event stream, open for as long as it is wanted
}

const (
	// maxBody bounds what narc downloads to time the transfer. Enough to see a
	// throughput problem, never enough to matter on a metered link.
	maxBody = 1 << 20

	// slowFirstByte is where a wait for the server stops being normal for a
	// request to /. Below it narc reports the number and judges nothing.
	slowFirstByte = time.Second

	// stalledAfter is how long a body must have been silent to be called stuck
	// and not just large. Reasoned, not measured.
	stalledAfter = 2 * time.Second
)

// arrivals remembers when the last byte came.
type arrivals struct {
	r    io.Reader
	last time.Time
}

func (a *arrivals) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.last = time.Now()
	}
	return n, err
}

// httpService reports whether the port is one narc can ask a GET of, and
// whether that is over TLS. An HTTP status from the identifying HEAD settles
// it; so does ALPN naming an HTTP protocol in the handshake.
func httpService(det *hostdetail.Report) (ok, overTLS bool) {
	if det == nil {
		return false, false
	}
	overTLS = len(det.Certs) > 0 && det.Certs[0].Err == ""
	if overTLS && (det.Certs[0].ALPN == "h2" || det.Certs[0].ALPN == "http/1.1") {
		return true, true
	}
	return len(det.Services) > 0 && det.Services[0].HTTPStatus > 0, overTLS
}

// probeHTTP makes the request. The connection goes to ip:port — the address the
// rest of the walk measured — with the typed name as Host and SNI, so the timing
// describes the same path every other row does. Certificates are not verified
// here: the TLS row has already judged the chain, and refusing to time a
// private-CA service would hide the one number this row exists for.
func probeHTTP(ctx context.Context, ip string, port int, host, reqPath string, overTLS bool, dns time.Duration) *HTTP {
	scheme := "http"
	if overTLS {
		scheme = "https"
	}
	if reqPath == "" {
		reqPath = "/"
	}
	u := url.URL{Scheme: scheme, Host: hostPort(host, port, overTLS), Path: reqPath}
	if p, q, ok := strings.Cut(reqPath, "?"); ok {
		u.Path, u.RawQuery = p, q
	}
	if typed, err := url.ParseRequestURI(reqPath); err == nil {
		// As typed: "/a%20b" went out as "/a%2520b", which is another page (F137).
		u.Path, u.RawPath, u.RawQuery = typed.Path, typed.RawPath, typed.RawQuery
	}
	h := &HTTP{URL: u.String(), DNS: dns}

	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{
			ServerName:         sniName(host),
			InsecureSkipVerify: true, //nolint:gosec // the TLS row judges the chain; this one only times it
		},
		ForceAttemptHTTP2:  true,
		DisableKeepAlives:  true,
		DisableCompression: true, // the byte count is what crossed the wire
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		// A redirect is an answer, and following it would time a different
		// server. Report where it points instead.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	var connStart, connDone, tlsStart, tlsDone, wrote, first time.Time
	trace := &httptrace.ClientTrace{
		ConnectStart:         func(string, string) { connStart = time.Now() },
		ConnectDone:          func(string, string, error) { connDone = time.Now() },
		TLSHandshakeStart:    func() { tlsStart = time.Now() },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { tlsDone = time.Now() },
		WroteRequest:         func(httptrace.WroteRequestInfo) { wrote = time.Now() },
		GotFirstResponseByte: func() { first = time.Now() },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(cctx, trace), http.MethodGet, u.String(), nil)
	if err != nil {
		h.Err = err.Error()
		return h
	}
	req.Header.Set("User-Agent", "narc")

	resp, err := client.Do(req)
	h.Connect = span(connStart, connDone)
	h.TLS = span(tlsStart, tlsDone)
	if err != nil {
		h.Err = requestErr(err, wrote)
		if !wrote.IsZero() && errors.Is(cctx.Err(), context.DeadlineExceeded) {
			// The request went out and nothing came back: that wait is the
			// measurement, and the most important one this row can make.
			h.FirstByte = time.Since(wrote)
		}
		return h
	}
	defer resp.Body.Close()
	h.Status, h.Proto = resp.StatusCode, resp.Proto
	h.Location = plain.Text(resp.Header.Get("Location"))
	h.FirstByte = span(wrote, first)

	h.stream = strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream")

	body := &arrivals{r: resp.Body, last: first}
	n, rerr := io.Copy(io.Discard, io.LimitReader(body, maxBody+1))
	h.Transfer = time.Since(first)
	if n > maxBody {
		n, h.Truncated = maxBody, true
	}
	h.Bytes = n
	if rerr != nil && !h.Truncated {
		h.Err = "reading the body: " + rerr.Error()
		h.quiet = time.Since(body.last)
		if errors.Is(rerr, context.DeadlineExceeded) || isTimeout(rerr) {
			h.unfinished = true
		}
	}
	return h
}

// requestErr words a failed request. A timeout after the request was written is
// the server not answering, which deserves saying in those words.
func requestErr(err error, wrote time.Time) string {
	if !wrote.IsZero() && (errors.Is(err, context.DeadlineExceeded) || isTimeout(err)) {
		return "no response within the time narc waits"
	}
	return err.Error()
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func span(a, b time.Time) time.Duration {
	if a.IsZero() || b.IsZero() || b.Before(a) {
		return 0
	}
	return b.Sub(a)
}

// hostPort is the URL authority: the port only when it is not the scheme's own.
func hostPort(host string, port int, overTLS bool) string {
	if (overTLS && port == 443) || (!overTLS && port == 80) {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// sniName is what goes out as SNI: nothing for an address, as crypto/tls does.
func sniName(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}

// network is the part of a request the network is responsible for.
func (h *HTTP) network() time.Duration { return h.DNS + h.Connect + h.TLS }

// Split is the one-line timing: "DNS 4ms · connect 16ms · TLS 31ms · first byte
// 4.2s · 18 KB in 40ms". Zero pieces are left out: a literal address has no DNS,
// plain HTTP has no TLS.
func (h *HTTP) Split() string {
	var parts []string
	add := func(label string, d time.Duration) {
		if d > 0 {
			parts = append(parts, label+" "+roundDur(d))
		}
	}
	add("DNS", h.DNS)
	add("connect", h.Connect)
	add("TLS", h.TLS)
	if h.Status == 0 && h.FirstByte > 0 {
		// The request went out and nothing came back: the number is how long
		// narc waited, not when a byte arrived.
		parts = append(parts, "no answer in "+roundDur(h.FirstByte))
	} else {
		add("first byte", h.FirstByte)
	}
	if h.Status != 0 {
		size := byteSize(h.Bytes)
		if h.Truncated {
			size = "first " + size
		}
		parts = append(parts, size+" in "+roundDur(h.Transfer))
	}
	return strings.Join(parts, " · ")
}

// statusText is "200 OK", or "301 → https://www.example.com/".
func (h *HTTP) statusText() string {
	s := strconv.Itoa(h.Status)
	if t := http.StatusText(h.Status); t != "" {
		s += " " + t
	}
	if h.Location != "" && h.Status >= 300 && h.Status < 400 {
		s = strconv.Itoa(h.Status) + " → " + plain.Cut(h.Location, 60)
	}
	return s
}

// judgeHTTP folds the request into the APP row. It only ever adds: a status
// the HEAD already explained (a 502) keeps its verdict, and the timing goes
// alongside.
func judgeHTTP(l *Layer, h *HTTP, target string) {
	if h == nil {
		return
	}
	get := "GET " + pathOf(h.URL)
	if h.Err != "" && h.Status == 0 {
		if h.FirstByte >= slowFirstByte && h.FirstByte > 3*h.network() && l.Status == OK {
			// Connected, sent the request, and the server never answered. The
			// HEAD that identified the service may have been cheap; a real GET
			// is what hangs.
			f := doctor.NewFinding(doctor.Warning, "app",
				fmt.Sprintf("no answer to %s in %s", get, roundDur(h.FirstByte)),
				"the network delivered the request ("+roundDur(h.network())+" to connect"+tlsClause(h)+
					"); the application is not answering it — check its slow-request log and what it waits on")
			l.Status, l.Finding = Degraded, &f
			l.Extra = append(l.Extra, splitLine(h))
			l.Verdict = fmt.Sprintf("the request reached %s in %s and the server sent nothing back in %s. "+
				"the application is stuck, not the network.", target, roundDur(h.network()), roundDur(h.FirstByte))
			return
		}
		l.Extra = append(l.Extra, doctor.NewFinding(doctor.Info, "app",
			get+" failed: "+h.Err, "narc timed nothing; the row above is from the identifying probe"))
		return
	}

	if l.Status != OK && h.Status < 500 && h.Err == "" {
		// The two requests disagree. Users send GET, so "the application is
		// down" would be false, and so would "healthy" (F155).
		head := l.Detail
		if head == "" {
			head = "no answer"
		}
		f := doctor.NewFinding(doctor.Warning, "app",
			fmt.Sprintf("%s answers %s, but a HEAD request for / got: %s", get, h.statusText(), head),
			"run this again: if it stays like this, only that request fails there, which matters to monitoring that sends HEAD; "+
				"if it changes, the application fails now and then: check its log")
		l.Status, l.Finding = Degraded, &f
		l.Verdict = fmt.Sprintf("%s works for %s, and failed a HEAD request for /. it is the application, not the network.", target, get)
		l.Extra = append(l.Extra, splitLine(h))
		return
	}
	if l.Status != OK {
		// Already judged by the identifying probe (a 502 from the HEAD). The
		// timing still helps, beneath it.
		l.Extra = append(l.Extra, splitLine(h))
		return
	}
	l.Detail = h.statusText() + " · " + h.Split()
	switch {
	case h.Status >= 500:
		// The HEAD answered fine and the GET did not: an application error on
		// the real request.
		f := doctor.NewFinding(doctor.Warning, "app",
			fmt.Sprintf("%s answers %s", get, h.statusText()),
			"check the application's own logs — it is reachable and it is erroring")
		l.Status, l.Finding = Degraded, &f
		l.Extra = append(l.Extra, splitLine(h))
		fine := "the network and the port are fine"
		if h.TLS > 0 {
			fine = "the network, the port and TLS are fine"
		}
		l.Verdict = fmt.Sprintf("%s, and %s answers %s to %s. "+
			"the application is erroring, not the network.", fine, target, h.statusText(), get)
	case h.Err != "" && h.unfinished && (h.stream || h.quiet < stalledAfter):
		// Open, and either moving or meant to stay open: not a fault.
		l.Extra = append(l.Extra, doctor.NewFinding(doctor.Info, "app",
			fmt.Sprintf("the answer to %s had not ended when narc stopped reading, after %s", get, byteSize(h.Bytes)),
			"a large or slow download looks like this; time it whole with: curl -o /dev/null "+h.URL))
	case h.Err != "":
		// The headers said 200, so everything above looked healthy (F106).
		what := "broke off after " + byteSize(h.Bytes)
		if h.unfinished {
			what = fmt.Sprintf("stopped after %s and sent nothing more for %s", byteSize(h.Bytes), roundDur(h.quiet))
		}
		f := doctor.NewFinding(doctor.Warning, "app",
			fmt.Sprintf("the answer to %s %s", get, what),
			"check the application's log and the upstream it reads from; if small pages work and large ones stop, "+
				"check the path's MTU: narc path "+hostOf(h.URL))
		l.Status, l.Finding = Degraded, &f
		l.Extra = append(l.Extra, splitLine(h))
		l.Verdict = fmt.Sprintf("%s answers %s to %s, but the answer never arrives whole: it %s.",
			target, h.statusText(), get, what)
	case slowServer(h):
		f := doctor.NewFinding(doctor.Warning, "app",
			fmt.Sprintf("%s: first byte took %s — the server is slow, not the network", get, roundDur(h.FirstByte)),
			"the network part took "+roundDur(h.network())+"; the wait is inside the application — "+
				"check its slow-request log and the upstreams it calls")
		l.Status, l.Finding = Degraded, &f
		l.Extra = append(l.Extra, splitLine(h))
		l.Verdict = fmt.Sprintf("the request reached %s in %s and then waited %s for the first byte. "+
			"the server is slow, not the network.", target, roundDur(h.network()), roundDur(h.FirstByte))
	}
}

// splitLine carries the timing under a row whose detail column is taken by a
// finding's title.
func splitLine(h *HTTP) doctor.Finding {
	return doctor.NewFinding(doctor.Info, "app", h.Split(), "timing of narc's request")
}

// stalled is true when the server went silent before its answer was whole, for
// longer than a pause in a stream that is meant to stay open.
func (h *HTTP) stalled() bool {
	return h != nil && h.Err != "" && !h.stream &&
		(h.unfinished && h.quiet >= stalledAfter || h.Status == 0 && h.FirstByte >= stalledAfter)
}

// slowServer is the claim this row exists to make, so it is made carefully: the
// wait must be long in absolute terms *and* dwarf the network's share. A 1.2 s
// first byte over a satellite link with a 900 ms handshake is the network.
func slowServer(h *HTTP) bool {
	return h.FirstByte >= slowFirstByte && h.FirstByte > 3*h.network()
}

func tlsClause(h *HTTP) string {
	if h.TLS > 0 {
		return " and negotiate TLS"
	}
	return ""
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func pathOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery
	}
	return u.Path
}

// roundDur keeps two or three significant figures: "4ms", "31ms", "4.2s".
func roundDur(d time.Duration) string {
	switch {
	case d >= 10*time.Second:
		return d.Round(time.Second).String()
	case d >= time.Second:
		return d.Round(100 * time.Millisecond).String()
	case d >= 10*time.Millisecond:
		return d.Round(time.Millisecond).String()
	case d >= time.Millisecond:
		return d.Round(100 * time.Microsecond).String()
	default:
		return d.Round(10 * time.Microsecond).String()
	}
}

func byteSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	default:
		return fmt.Sprintf("%d B", n)
	}
}
