package doctor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// Captive portal (DOC-CHK-07). A hotel or airport network answers DNS and the
// gateway answers ping, so every lower check passes — and nothing works until
// someone clicks "accept" on a page they never saw, because the laptop's
// browser was never opened. One plain-HTTP request to an endpoint that always
// answers "204 No Content" tells the two apart: a portal has to rewrite it.
//
// cp.cloudflare.com is used because the upstream check already talks to
// Cloudflare (1.1.1.1); doctor contacts no new party for this. The response's
// Date header is also the clock check's reference — a second request would
// buy nothing a one-second resolution can't already say.

var portalURL = "http://cp.cloudflare.com/generate_204"

const portalTimeout = 2 * time.Second

// webProbe is the one request, shared by the portal and clock checks.
type webProbe struct {
	err      error
	status   int
	location string    // redirect target, for a portal
	body     string    // first bytes of an unexpected answer
	date     time.Time // server's Date header; zero if absent
	rtt      time.Duration
	local    time.Time // local time at the midpoint of the request
}

// sharedWeb is the request's slot, shared by every check of one run.
type sharedWeb struct {
	once  sync.Once
	probe *webProbe
}

// probeWeb runs the request once per doctor run, whichever check asks first.
func (r *Report) probeWeb(ctx context.Context) *webProbe {
	r.mu.Lock()
	if r.web == nil {
		r.web = &sharedWeb{}
	}
	w := r.web
	r.mu.Unlock()
	w.once.Do(func() { w.probe = fetchProbe(ctx, portalURL, nil) })
	return w.probe
}

// fetchProbe asks for u once. A nil resolver is the host's own.
func fetchProbe(ctx context.Context, u string, names *net.Resolver) *webProbe {
	ctx, cancel := context.WithTimeout(ctx, portalTimeout)
	defer cancel()
	client := &http.Client{
		// No proxy: a portal intercepts the network itself, and a proxy would
		// answer for it. No redirects: the redirect is the finding.
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: (&net.Dialer{Resolver: names}).DialContext},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return &webProbe{err: err}
	}
	req.Header.Set("User-Agent", "narc-doctor")
	var asked, told atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { asked.Store(true) },
		DNSDone:  func(httptrace.DNSDoneInfo) { told.Store(true) },
	}))
	start := time.Now()
	resp, err := client.Do(req)
	p := &webProbe{rtt: time.Since(start)}
	p.local = start.Add(p.rtt / 2)
	if err != nil {
		p.err = err
		var dns *net.DNSError
		if ctx.Err() != nil && asked.Load() && !told.Load() && !errors.As(err, &dns) {
			// The transport gives up with the context's error, which does not say
			// that the time went into the lookup.
			p.err = &net.DNSError{Err: err.Error(), Name: req.URL.Hostname(), IsTimeout: true}
		}
		return p
	}
	defer resp.Body.Close()
	p.status = resp.StatusCode
	p.location = resp.Header.Get("Location")
	if d, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		p.date = d
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	p.body = strings.TrimSpace(string(b))
	return p
}

func checkPortal(ctx context.Context, r *Report, _ Options) {
	if len(DefaultIfaces()) == 0 {
		return // the gateway check reports a host with no route
	}
	p := r.probeWeb(ctx)
	r.portalAnswer(p, ctx.Err() == nil && scan.CanSend() == nil)
}

// portalAnswer judges the reply. able: narc had the time and the means to ask.
func (r *Report) portalAnswer(p *webProbe, able bool) {
	f, ok := judgePortal(p)
	if !ok {
		var dns *net.DNSError
		if p != nil && errors.As(p.err, &dns) && able {
			r.noLookup = dns // what it means depends on the gateway check
			return
		}
		r.skip("captive portal: no answer from %s", portalHost())
		return
	}
	if f == nil {
		r.ok("no captive portal: plain HTTP reaches the internet unmodified")
		return
	}
	r.add(*f)
}

func portalHost() string {
	u, err := url.Parse(portalURL)
	if err != nil {
		return portalURL
	}
	return u.Hostname()
}

// judgeLookup is for a real name that the DNS servers have no address for. The
// question of checkDNS can't show that: it is about a name that does not exist,
// and a resolver may answer it by itself while its own upstream is dead (F149).
func judgeLookup(r *Report) {
	if r.noLookup == nil {
		return
	}
	if !r.online {
		// Without the internet a resolver can't look names up: not its fault.
		r.skip("captive portal: %s was not found, and the internet is not reachable", portalHost())
		return
	}
	if r.dnsReported {
		// The DNS check has reported the servers: one fault, one finding (F167).
		r.skip("captive portal: %s could not be looked up", portalHost())
		return
	}
	title := fmt.Sprintf("the internet is reachable, but the name %s can't be looked up", portalHost())
	var dns *net.DNSError
	if errors.As(r.noLookup, &dns) && dns.IsTimeout {
		if r.deadResolver {
			// The lookup may have spent its time on the one already reported.
			r.skip("captive portal: %s was not looked up in %s", portalHost(), portalTimeout)
			return
		}
		title = fmt.Sprintf("the internet is reachable, but looking up %s got no answer in %s", portalHost(), portalTimeout)
	}
	r.add(NewFinding(Warning, "dns", title,
		"see if other names work: getent hosts example.com; if not, the DNS server can't reach its own upstream: "+
			"check it, or put another one in /etc/resolv.conf; if they do, something here blocks this one name").
		WithDetail("%v; without this name narc could not look for a captive portal", r.noLookup))
}

// judgePortal returns (nil, true) for a clean answer, a finding for a
// rewritten one, and ok=false when the request never got an answer — the
// upstream check is what speaks to an unreachable internet.
func judgePortal(p *webProbe) (*Finding, bool) {
	if p == nil || p.err != nil {
		return nil, false
	}
	switch {
	case p.status == http.StatusNoContent:
		return nil, true
	case p.status >= 300 && p.status < 400:
		where := p.location
		if u, err := url.Parse(p.location); err == nil && u.Host != "" {
			where = u.Host
		}
		f := NewFinding(Critical, "internet",
			fmt.Sprintf("you are behind a login page — the network redirects web requests to %s", where),
			"open any http:// address in a browser (http://neverssl.com) and sign in or accept the terms; "+
				"HTTPS sites fail until you do").
			WithDetail("a request that should answer 204 got %d → %s", p.status, p.location)
		return &f, true
	default:
		body := p.body
		if len(body) > 60 {
			body = body[:60] + "…"
		}
		detail := fmt.Sprintf("a request that should answer 204 with no body got %d", p.status)
		if body != "" {
			detail += fmt.Sprintf(" and %q", body)
		}
		f := NewFinding(Warning, "internet",
			"something on the network answers for the internet — a captive portal or a filtering proxy is rewriting plain HTTP",
			"if a browser shows a login or terms page, accept it; otherwise ask whoever runs the network what intercepts port 80").
			WithDetail("%s", detail)
		return &f, true
	}
}
