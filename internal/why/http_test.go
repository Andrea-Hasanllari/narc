package why

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/hostdetail"
	"github.com/Andrea-Hasanllari/narc/internal/path"
)

// serve starts h and returns the address pieces probeHTTP takes.
func serve(t *testing.T, h http.HandlerFunc, overTLS bool) (ip string, port int) {
	t.Helper()
	var srv *httptest.Server
	if overTLS {
		srv = httptest.NewTLSServer(h)
	} else {
		srv = httptest.NewServer(h)
	}
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	host, p, _ := net.SplitHostPort(u.Host)
	port, _ = strconv.Atoi(p)
	return host, port
}

func appOK() Layer { return Layer{Name: LayerApp, Status: OK, Detail: "answering: HTTP/1.1 200 OK"} }

func TestHTTPFastIsJustNumbers(t *testing.T) {
	ip, port := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" || r.URL.RawQuery != "full=1" {
			t.Errorf("request for %q ? %q", r.URL.Path, r.URL.RawQuery)
		}
		w.Write([]byte(strings.Repeat("x", 3000)))
	}, true)
	h := probeHTTP(context.Background(), ip, port, ip, "/health?full=1", true, 4*time.Millisecond)
	if h.Err != "" || h.Status != 200 || h.Bytes != 3000 {
		t.Fatalf("got %+v", h)
	}
	if h.TLS <= 0 || h.Connect <= 0 || h.DNS != 4*time.Millisecond {
		t.Errorf("timing pieces missing: %+v", h)
	}
	l := appOK()
	judgeHTTP(&l, h, "x:443")
	if l.Status != OK || l.Finding != nil {
		t.Errorf("a fast 200 was judged: %+v", l)
	}
	for _, want := range []string{"200 OK", "DNS 4ms", "connect ", "TLS ", "first byte ", "2 KB in "} {
		if !strings.Contains(l.Detail, want) {
			t.Errorf("detail %q lacks %q", l.Detail, want)
		}
	}
}

// The sentence the row exists for, and the care it is said with.
func TestHTTPSlowServer(t *testing.T) {
	ip, port := serve(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1200 * time.Millisecond)
		w.Write([]byte("late"))
	}, false)
	h := probeHTTP(context.Background(), ip, port, ip, "/", false, 0)
	l := appOK()
	judgeHTTP(&l, h, "x:80")
	if l.Status != Degraded || l.Finding == nil {
		t.Fatalf("a 1.2 s first byte on loopback was not judged: %+v", l)
	}
	if !strings.Contains(l.Verdict, "the server is slow, not the network") {
		t.Errorf("verdict = %q", l.Verdict)
	}
	if len(l.Extra) == 0 || !strings.Contains(l.Extra[0].Title, "first byte 1.2s") {
		t.Errorf("the split is not under the row: %+v", l.Extra)
	}
	if strings.Contains(l.Verdict, "TLS") {
		t.Errorf("plain HTTP verdict mentions TLS: %q", l.Verdict)
	}
}

// When the network's share is comparable, a long first byte is not the
// server's fault, and narc must not say it is.
func TestSlowServerNeedsTheNetworkToBeQuick(t *testing.T) {
	far := &HTTP{Status: 200, Connect: 450 * time.Millisecond, TLS: 900 * time.Millisecond, FirstByte: 1300 * time.Millisecond}
	if slowServer(far) {
		t.Error("a 1.3 s first byte behind a 1.35 s handshake was blamed on the server")
	}
	near := &HTTP{Status: 200, Connect: 5 * time.Millisecond, TLS: 20 * time.Millisecond, FirstByte: 1300 * time.Millisecond}
	if !slowServer(near) {
		t.Error("a 1.3 s first byte behind a 25 ms handshake was not")
	}
	if slowServer(&HTTP{Status: 200, FirstByte: 900 * time.Millisecond}) {
		t.Error("900 ms was called slow")
	}
}

func TestHTTPErrorAndRedirect(t *testing.T) {
	ip, port := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/err":
			w.WriteHeader(500)
		case "/moved":
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusMovedPermanently)
		case "/":
			t.Error("the redirect was followed")
		}
	}, false)

	h := probeHTTP(context.Background(), ip, port, ip, "/err", false, 0)
	l := appOK()
	judgeHTTP(&l, h, "x:80")
	if l.Status != Degraded || !strings.Contains(l.Finding.Title, "GET /err answers 500") {
		t.Errorf("500: %+v", l)
	}
	if !strings.Contains(l.Verdict, "the application is erroring") || strings.Contains(l.Verdict, "TLS") {
		t.Errorf("500 verdict = %q", l.Verdict)
	}

	h = probeHTTP(context.Background(), ip, port, ip, "/moved", false, 0)
	l = appOK()
	judgeHTTP(&l, h, "x:80")
	if h.Status != 301 || h.Location != "https://elsewhere.example/" || l.Status != OK {
		t.Errorf("redirect: %+v / %+v", h, l)
	}
	if !strings.HasPrefix(l.Detail, "301 → https://elsewhere.example/") {
		t.Errorf("redirect detail = %q", l.Detail)
	}
}

// A request that went out and was never answered is the server stuck — and the
// split must say "no answer in", not pretend a first byte arrived.
func TestHTTPNoAnswer(t *testing.T) {
	release := make(chan struct{})
	ip, port := serve(t, func(w http.ResponseWriter, r *http.Request) { <-release }, false)
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	h := probeHTTP(ctx, ip, port, ip, "/", false, 0)
	if h.Status != 0 || h.Err == "" || h.FirstByte < time.Second {
		t.Fatalf("got %+v", h)
	}
	if s := h.Split(); !strings.Contains(s, "no answer in 1.") || strings.Contains(s, "first byte") {
		t.Errorf("split = %q", s)
	}
	l := appOK()
	judgeHTTP(&l, h, "x:80")
	if l.Status != Degraded || !strings.Contains(l.Verdict, "the application is stuck, not the network") {
		t.Errorf("hang: %+v", l)
	}
}

// A row the identifying probe already judged keeps its verdict.
func TestHTTPKeepsAnEarlierVerdict(t *testing.T) {
	l := Layer{Name: LayerApp, Status: Broken, Verdict: "the proxy is up; the application is not"}
	judgeHTTP(&l, &HTTP{Status: 502, Connect: time.Millisecond, FirstByte: 2 * time.Millisecond}, "x")
	if l.Status != Broken || l.Verdict != "the proxy is up; the application is not" || len(l.Extra) != 1 {
		t.Errorf("got %+v", l)
	}
}

func TestParseTargetURLPath(t *testing.T) {
	tests := []struct {
		in   string
		host string
		port int
		path string
	}{
		{"https://api.example.com/health?full=1#top", "api.example.com", 443, "/health?full=1"},
		{"https://api.example.com/", "api.example.com", 443, "/"},
		{"http://api.example.com:8080/x", "api.example.com", 8080, "/x"},
		{"https://api.example.com?q=1", "api.example.com", 443, "/?q=1"},
		{"https://[::1]/x", "::1", 443, "/x"},
		{"https://[::1]:8443", "::1", 8443, ""},
		{"postgres://db.example.com/app", "db.example.com", 5432, ""},
		{"api.example.com:443", "api.example.com", 443, ""},
	}
	for _, tc := range tests {
		got, err := ParseTarget(tc.in)
		if err != nil {
			t.Errorf("%s: %v", tc.in, err)
			continue
		}
		if got.Host != tc.host || got.Port != tc.port || got.Path != tc.path {
			t.Errorf("%s: got %+v, want %s %d %q", tc.in, got, tc.host, tc.port, tc.path)
		}
	}
}

// F106: 200 OK and then nothing was "healthy".
func TestHTTPAnswerThatNeverArrivesWhole(t *testing.T) {
	for _, tc := range []struct {
		name string
		h    HTTP
		want Status
	}{
		{"stalled", HTTP{Err: "deadline", unfinished: true, quiet: 5 * time.Second}, Degraded},
		{"cut off", HTTP{Err: "unexpected EOF"}, Degraded},
		{"still moving", HTTP{Err: "deadline", unfinished: true, quiet: 50 * time.Millisecond}, OK},
		{"event stream", HTTP{Err: "deadline", unfinished: true, quiet: 5 * time.Second, stream: true}, OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.h.URL, tc.h.Status, tc.h.Bytes, tc.h.Connect = "http://www.example/", 200, 7, time.Millisecond
			l := Layer{Name: LayerApp, Status: OK}
			judgeHTTP(&l, &tc.h, "www.example:80")
			if l.Status != tc.want || (l.Finding == nil) == (tc.want == Degraded) {
				t.Errorf("status %v, finding %+v", l.Status, l.Finding)
			}
			if tc.want == OK && len(l.Extra) == 0 {
				t.Error("nothing says that the body was not read to its end")
			}
		})
	}
}

func TestProbeHTTPSeesTheBodyBreakOff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100000")
		_, _ = w.Write([]byte("partial"))
	}))
	defer srv.Close()
	h := probeHTTP(context.Background(), "127.0.0.1", srv.Listener.Addr().(*net.TCPAddr).Port, "127.0.0.1", "/", false, 0)
	if h.Status != 200 || h.Err == "" || h.unfinished || h.Bytes != 7 {
		t.Errorf("got %+v", h)
	}
}

func TestProbeHTTPAsksForThePathAsTyped(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.RequestURI }))
	defer srv.Close()
	for typed, want := range map[string]string{
		"": "/", "/a%20b": "/a%20b", "/a%2Fb?x=%20y&z": "/a%2Fb?x=%20y&z", "/plain?q=1": "/plain?q=1", "//two": "//two",
	} {
		tg, err := ParseTarget("http://127.0.0.1" + typed)
		if err != nil {
			t.Fatal(err)
		}
		probeHTTP(context.Background(), "127.0.0.1", srv.Listener.Addr().(*net.TCPAddr).Port, "127.0.0.1", tg.Path, false, 0)
		if got != want {
			t.Errorf("%q: asked for %s, want %s", typed, got, want)
		}
	}
}

// F155: a server that has no HEAD, or fails only that, serves its users.
func TestAWebServerIsJudgedByGETNotByHEAD(t *testing.T) {
	page := &HTTP{URL: "http://x/", Status: 200, Connect: time.Millisecond, FirstByte: 2 * time.Millisecond}
	w := &walk{report: &Report{Target: "x:80"}, port: 80}
	for _, tc := range []struct {
		head      int
		banner    string
		want, bad Status // with a GET that works, and with one that gives the same error
	}{
		{501, "HTTP/1.0 501 Unsupported method", OK, Degraded},
		{500, "HTTP/1.1 500 Internal Server Error", Degraded, Degraded},
		{502, "HTTP/1.1 502 Bad Gateway", Degraded, Broken},
	} {
		det := &hostdetail.Report{Services: []hostdetail.Service{{Port: 80, State: "open", Source: "native", HTTPStatus: tc.head, Banner: tc.banner}}}
		l := w.probeApp(det)
		judgeHTTP(&l, page, "x:80")
		if l.Status != tc.want || strings.Contains(l.Verdict, "behind it is not") {
			t.Errorf("HEAD %d, GET 200: %v %q", tc.head, l.Status, l.Verdict)
		}
		same := *page
		same.Status = tc.head
		l = w.probeApp(det)
		judgeHTTP(&l, &same, "x:80")
		if l.Status != tc.bad {
			t.Errorf("HEAD and GET %d: %v", tc.head, l.Status)
		}
	}
}

// F159: a GET that got nothing back left the row, and the verdict, healthy.
func TestAWebServerThatDropsEveryGETIsNotHealthy(t *testing.T) {
	ip, port := serve(t, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, false)
	h := probeHTTP(context.Background(), ip, port, ip, "/", false, 0)
	l := appOK()
	judgeHTTP(&l, h, "x:80")
	if l.Status != Degraded || l.Finding == nil || !strings.Contains(l.Finding.Title, "the server closed the connection") {
		t.Errorf("got %+v from %+v", l, h)
	}

	for _, tc := range []struct {
		err  error
		want Status
	}{
		{syscall.ECONNRESET, Degraded},
		{syscall.EMFILE, Skipped}, // narc's own fault
		{errors.New("remote error: tls: certificate required"), Skipped},
		{errors.New("remote error: tls: internal error"), Degraded},
	} {
		l := appOK()
		judgeHTTP(&l, &HTTP{URL: "http://x/", Err: tc.err.Error(), failure: tc.err, certAsked: true}, "x:80")
		if l.Status != tc.want {
			t.Errorf("%v: %+v", tc.err, l)
		}
	}
	l = appOK()
	refused := errors.New("remote error: tls: handshake failure")
	if judgeHTTP(&l, &HTTP{URL: "https://x/", Err: refused.Error(), failure: refused}, "x:443"); l.Status != Degraded {
		t.Errorf("the server asked for no certificate: %+v", l)
	}
	l = Layer{Name: LayerApp, Status: Broken, Detail: "HTTP/1.1 502 Bad Gateway"}
	judgeHTTP(&l, h, "x:80")
	if l.Status != Broken || len(l.Extra) != 1 {
		t.Errorf("two requests that fail are an outage: %+v", l)
	}
}

// F160, F161: what may be said when the HEAD failed and the GET did not.
func TestWhenHEADAndGETDisagree(t *testing.T) {
	bad := Layer{Name: LayerApp, Status: Broken, Detail: "HTTP/1.1 502 Bad Gateway"}
	l := bad
	judgeHTTP(&l, &HTTP{URL: "http://x/health", Status: 200}, "x:80")
	if l.Status != Degraded || strings.Contains(l.Finding.Remedy, "only that request") {
		t.Errorf("another page was asked for: %+v", l.Finding)
	}
	l = bad
	judgeHTTP(&l, &HTTP{URL: "http://x/", Status: 200, Err: "deadline", unfinished: true, Bytes: 9000}, "x:80")
	if l.Status != Degraded || strings.Contains(l.Verdict, "behind it is not") || len(l.Extra) != 2 {
		t.Errorf("a long download: %+v", l)
	}
	l = bad
	judgeHTTP(&l, &HTTP{URL: "http://x/", Status: 404}, "x:80")
	if strings.Contains(l.Verdict, "works") || !strings.Contains(l.Verdict, "answers 404") {
		t.Errorf("a 404 does not work: %q", l.Verdict)
	}
	l = Layer{Name: LayerApp, Status: Degraded, Detail: "HTTP/1.1 500 Internal Server Error"}
	judgeHTTP(&l, &HTTP{URL: "http://x/", Status: 502}, "x:80")
	if l.Status != Degraded || !strings.Contains(l.Finding.Title, "502") {
		t.Errorf("the GET is what users get: %+v", l.Finding)
	}
}

// The HEAD waits less long than the GET, so a server that is slow with
// everything looked like one that fails HEAD.
func TestASlowServerDoesNotFailHEAD(t *testing.T) {
	l := Layer{Name: LayerApp, Status: Degraded}
	judgeHTTP(&l, &HTTP{URL: "http://x/", Status: 200, Connect: time.Millisecond, FirstByte: 3 * time.Second}, "x:80")
	if l.Status != Degraded || !strings.Contains(l.Verdict, "the server is slow") {
		t.Errorf("got %+v", l)
	}
}

// A port that spoke, or hung up, does not "answer nothing" because its process
// is stuck.
func TestAnAnswerThatIsNotHTTPIsNoStuckProcess(t *testing.T) {
	for greeting, want := range map[string]Status{
		"SSH-2.0-OpenSSH_9.6\r\n":            Skipped,
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n": Skipped, // Go words this one as a bad status code
		"220 mail.example ESMTP\r\n":         Skipped,
		"HTTP/1.1\r\n\r\n":                   Degraded,
		"HTTP/1.1 abc OK\r\n\r\n":            Degraded,
		"HTTP/1.1 200 OK\r\nContent-Le":      Degraded,
		"":                                   Degraded,
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				io.WriteString(c, greeting)
				bufio.NewReader(c).ReadString('\n') // the request, so that closing is no reset
				c.Close()
			}
		}()
		port := ln.Addr().(*net.TCPAddr).Port
		w := &walk{report: &Report{Target: "x:8080"}, port: 8080}
		l := w.probeApp(&hostdetail.Report{Services: []hostdetail.Service{{Port: 8080, State: "open", Source: "port", Name: "http-alt"}}})
		judgeHTTP(&l, probeHTTP(context.Background(), "127.0.0.1", port, "127.0.0.1", "/", false, 0), "x:8080")
		ln.Close()
		if l.Status != want || strings.Contains(l.Verdict, "stuck") {
			t.Errorf("%q: %+v", greeting, l)
		}
	}
}

// A handshake that nobody answered was "not TLS" on 8080, because the port's
// usual name passed for an identified service.
func TestAnUnfinishedHandshakeIsNotPlainText(t *testing.T) {
	for source, want := range map[string]bool{"port": true, "native": false} {
		det := &hostdetail.Report{TLSTimedOut: []int{8080}, Services: []hostdetail.Service{{Port: 8080, State: "open", Source: source, Name: "http-alt"}}}
		if got := tlsUnread(det, 8080); got != want {
			t.Errorf("%s: %v", source, got)
		}
		det.Services[0].HTTPStatus = 400 // "Client sent an HTTP request to an HTTPS server"
		if !tlsUnread(det, 8080) {
			t.Errorf("%s: a 400 to plain HTTP beside a handshake that hangs", source)
		}
	}
}

// A handshake proves that TLS works, on any port, and not the service inside it.
func TestSilenceInsideTLSIsNotHealth(t *testing.T) {
	w := &walk{report: &Report{Target: "x:9999"}, port: 9999}
	l := w.probeApp(&hostdetail.Report{Certs: []hostdetail.Cert{{Port: 9999}},
		Services: []hostdetail.Service{{Port: 9999, State: "open", Source: "native", Name: "tls"}}})
	if l.Status != Skipped {
		t.Errorf("got %+v", l)
	}
	l = w.probeApp(&hostdetail.Report{Certs: []hostdetail.Cert{{Port: 9999, BrokeOff: "EOF"}},
		Services: []hostdetail.Service{{Port: 9999, State: "open", Source: "native", Name: "tls"}}})
	if l.Status != Degraded {
		t.Errorf("no handshake completes: %+v", l)
	}
}

// The transport's goroutines go on after narc's time is up. Run with -race.
func TestTimesAreReadWhileTheHandshakeHangs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	for range 20 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		if h := probeHTTP(ctx, "127.0.0.1", port, "127.0.0.1", "/", true, 0); h.Err == "" {
			t.Error("a mute server gave an answer")
		}
		cancel()
	}
}

// F143, F162: the stall that service sees has to reach the L3 row, for a web
// answer and for a TLS handshake.
func TestAStallIsWeighedWithVanishingPings(t *testing.T) {
	ev := evidence{icmpOK: true, icmpAvailable: true, tcpOpen: true, mtuProbed: true, mtu: path.MTU{Probed: true, Interface: 1500, Measured: 1284, Blackhole: true}}
	hold := make(chan struct{})
	_, web := serve(t, func(_ http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			<-hold
		}
	}, false)
	t.Cleanup(func() { close(hold) })
	ports := []int{web}
	mute, err := net.Listen("tcp", "127.0.0.1:8443")
	if err != nil {
		t.Logf("without the TLS half, which needs a conventional port: %v", err)
	} else {
		t.Cleanup(func() { mute.Close() })
		ports = append(ports, 8443)
	}
	for _, port := range ports {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			l3, l4 := classify(ev, port)
			tgt := Target{Host: "127.0.0.1", Port: port, IsAddr: true}
			w := &walk{report: &Report{Target: tgt.String(), Layers: []Layer{l3, l4}}, target: tgt, port: port}
			w.service(ctx, "127.0.0.1", ev)
			if l := w.report.layer(LayerL3); l.Status != Degraded || !strings.Contains(l.Verdict, "the service is stuck") {
				t.Errorf("L3: %+v", l)
			}
		})
	}
}

// F171: a web server that drops HEAD serves its users.
func TestAWebServerThatDropsHEADIsAskedWithGET(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:8008")
	if err != nil {
		t.Skipf("a port that serves HTTP by custom is needed: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			panic(http.ErrAbortHandler)
		}
	})}
	go srv.Serve(l)
	defer srv.Close()
	tgt := Target{Host: "127.0.0.1", Port: 8008, IsAddr: true}
	w := &walk{report: &Report{Target: tgt.String()}, target: tgt, port: 8008}
	w.service(context.Background(), "127.0.0.1", evidence{tcpOpen: true})
	if a := w.report.layer(LayerApp); a.Status != Degraded || !strings.Contains(a.Finding.Title, "GET / answers 200 OK") {
		t.Errorf("got %+v", a)
	}
}

// F175: a server that wants a client certificate is not stuck.
func TestAServerThatWantsAClientCertificate(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		srv := httptest.NewUnstartedServer(http.NotFoundHandler())
		srv.TLS = &tls.Config{MaxVersion: version, ClientAuth: tls.RequireAnyClientCert}
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		port := srv.Listener.Addr().(*net.TCPAddr).Port
		tgt := Target{Host: "127.0.0.1", Port: port, IsAddr: true}
		w := &walk{report: &Report{Target: tgt.String()}, target: tgt, port: port}
		w.service(context.Background(), "127.0.0.1", evidence{tcpOpen: true})
		srv.Close()
		tl, a := w.report.layer(LayerTLS), w.report.layer(LayerApp)
		if a.Status != Skipped || !strings.Contains(a.Detail, "client certificate") || tl.Subject == "—" {
			t.Errorf("%x: TLS %+v, APP %+v", version, tl, a)
		}
	}
}

// F134: which of its instances a SQL Server DSN means is not known without a port.
func TestADSNWithoutAPortIsNotTheServerOn1433(t *testing.T) {
	tgt := Target{Host: "db1.example", Port: 1433}
	w := &walk{report: &Report{Target: tgt.String()}, target: tgt, port: 1433, opts: Options{DSN: "sqlserver://u:p@db1.example/SALES"}}
	l := w.probeDep(context.Background(), "192.0.2.1", &hostdetail.Report{})
	if l.Status != Skipped || !strings.Contains(l.Detail, "SALES") {
		t.Errorf("got %+v", l)
	}
}

// Go gives up on a connection that speaks before the request is on it, and
// whether the greeting or the request was first is a matter of microseconds.
func TestAGreetingWaitsForTheRequest(t *testing.T) {
	for name, end := range map[string]func(*watchedConn){
		"written": func(c *watchedConn) { c.Write([]byte("GET")) },
		"closed":  func(c *watchedConn) { c.Close() },
	} {
		near, far := net.Pipe()
		c := &watchedConn{Conn: near}
		c.holdReads()
		go io.WriteString(far, "SSH-2.0-OpenSSH_9.6\r\n")
		go io.Copy(io.Discard, far)
		read := make(chan int, 1)
		go func() {
			n, _ := c.Read(make([]byte, 64))
			read <- n
		}()
		select {
		case n := <-read:
			t.Errorf("%s: %d bytes were read before the request", name, n)
		case <-time.After(50 * time.Millisecond):
		}
		end(c)
		select {
		case n := <-read:
			if (n > 0) != (name == "written") {
				t.Errorf("%s: read %d bytes", name, n)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the read never came back", name)
		}
		far.Close()
		near.Close()
	}
}

// The same inside TLS, where the handshake writes before the request does.
func TestAGreetingInsideTLSIsAnAnswer(t *testing.T) {
	web := httptest.NewUnstartedServer(nil)
	web.StartTLS() // for its certificate
	defer web.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, "220 ready\r\n")
				bufio.NewReader(c).ReadString('\n')
			}()
		}
	}()
	for range 20 {
		h := probeHTTP(context.Background(), "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, "127.0.0.1", "/", true, 0)
		if !h.unread || !strings.Contains(h.Err, "malformed HTTP") {
			t.Fatalf("a greeting was read as: %s", h.Err)
		}
	}
}

// What a redirect says about the port that was asked, and whether it names the
// host as narc did.
func TestARedirectToHTTPSOnTheSamePort(t *testing.T) {
	for _, tc := range []struct {
		url, location      string
		status             int
		samePort, sameName bool
	}{
		{"http://web.example:8080/", "https://web.example:8080/", 301, true, true},
		{"http://web.example:8080/", "https://WEB.example:8080/login", 307, true, true},
		{"http://[2001:db8::1]:9090/", "https://[2001:db8::1]:9090/", 301, true, true},
		{"http://192.0.2.7:8080/", "https://web.example:8080/", 301, true, false},
		{"http://web.example:8080/", "https://web.example/", 301, false, false},
		{"http://web.example/", "https://web.example/", 301, false, false},
		{"http://web.example:8080/", "http://web.example:8080/", 301, false, false},
		{"http://web.example:8080/", "/login", 302, false, false},
		{"http://web.example:8080/", "https://web.example:8080/", 200, false, false},
		{"https://web.example:8080/", "https://web.example:8080/", 301, false, false},
	} {
		h := &HTTP{URL: tc.url, Location: tc.location, Status: tc.status}
		if port, name := h.httpsHere(); port != tc.samePort || name != tc.sameName {
			t.Errorf("%s -> %d %s: same port %v, same name %v", tc.url, tc.status, tc.location, port, name)
		}
	}
}

func testKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A damaged answer may be the path's doing, so the network is not cleared of it (F204).
func TestADamagedHandshakeDoesNotClearTheNetwork(t *testing.T) {
	w := &walk{report: &Report{Target: "x"}, port: 443}
	var damaged, key Layer
	w.brokenHandshake(&damaged, "its answer was damaged or changed")
	w.brokenHandshake(&key, hostdetail.WrongKey)
	if strings.Contains(damaged.Verdict, "network is fine") || !strings.Contains(key.Verdict, "network is fine") {
		t.Errorf("damaged: %q\nwrong key: %q", damaged.Verdict, key.Verdict)
	}
}

// peeked is a connection whose first bytes were read into r.
type peeked struct {
	net.Conn
	r io.Reader
}

func (p peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

// Behind that redirect no handshake succeeds, so every user fails. It was "not
// TLS" and healthy, and a 400 was a healthy page (F194, F202).
func TestAnHTTPSPortWhoseHandshakeFailsIsNotHealthy(t *testing.T) {
	own, other := testKey(t), testKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, own.Public(), own)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: other}}}
	for name, want := range map[string]struct{ tls, app Status }{
		"itself": {Degraded, Skipped},
		"named":  {Skipped, Skipped}, // by address, and sent to the full name (F197)
		"400":    {Skipped, Skipped},
		// What the requests did show is not lost under "not checked" (F201).
		"named, HEAD 502": {Skipped, Degraded},
		"named, slow":     {Skipped, Degraded},
		"400, slow":       {Skipped, Degraded},
		"other":           {NA, OK},
		// The handshake does not hang here: it is refused, or the connection closed.
		"itself, alert":          {Skipped, Skipped}, // by address a server may want a name (F204)
		"itself, alert by name":  {Degraded, Skipped},
		"itself, cipher by name": {Skipped, Skipped}, // it may want a cipher narc has not (F204)
		"itself, alpn by name":   {Skipped, Skipped},
		"itself, old by name":    {Skipped, Skipped},  // an answer narc cannot use is narc's limit (F204)
		"itself, wrongkey":       {Degraded, Skipped}, // no client accepts that, by address either (F204)
		"400, wrongkey by name":  {Degraded, Skipped},
		"itself, close":          {Degraded, Skipped},
		"itself, plain":          {Degraded, Skipped},
		"named, alert":           {Skipped, Skipped},
		"named, close":           {Skipped, Skipped},
		"named, plain":           {NA, Skipped},
		"400, alert":             {Skipped, Skipped}, // by address a server may want a name
		"400, alert by name":     {Degraded, Skipped},
		"400, cipher by name":    {Skipped, Skipped},
		"400, old by name":       {Skipped, Skipped},
		"400, close":             {Skipped, Skipped},
		"400, plain":             {NA, OK}, // it says 400 to everything, TLS too
		"ok, alert":              {Skipped, OK},
		"ok, old by name":        {Skipped, OK},
		"ok, close":              {NA, OK},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			port := ln.Addr().(*net.TCPAddr).Port
			kind, how, _ := strings.Cut(name, ", ")
			answer := map[string]string{
				"itself": fmt.Sprintf("301 Moved\r\nLocation: https://127.0.0.1:%d/", port),
				"named":  fmt.Sprintf("301 Moved\r\nLocation: https://web.example:%d/", port),
				"400":    "400 Bad Request",
				"ok":     "200 OK",
				"other":  "301 Moved\r\nLocation: https://127.0.0.1/",
			}[kind]
			if strings.HasSuffix(how, "by name") {
				answer = strings.Replace(answer, "127.0.0.1", "localhost", 1)
			}
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						r := bufio.NewReader(c)
						if b, err := r.Peek(1); err != nil || b[0] == 0x16 { // a TLS hello
							switch hello, _, _ := strings.Cut(how, " "); hello {
							case "alert":
								c.Write([]byte{21, 3, 3, 0, 2, 2, 80})
							case "cipher":
								c.Write([]byte{21, 3, 3, 0, 2, 2, 40})
							case "alpn":
								c.Write([]byte{21, 3, 3, 0, 2, 2, 120})
							case "wrongkey":
								tls.Server(peeked{c, r}, wrongKey).Handshake()
							case "old": // a ServerHello for TLS 1.0
								c.Write(append([]byte{22, 3, 1, 0, 42, 2, 0, 0, 38, 3, 1}, make([]byte, 36)...))
							case "plain":
								io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
							case "close":
							default:
								io.Copy(io.Discard, r)
							}
							return
						}
						req, err := http.ReadRequest(r)
						if err != nil {
							return
						}
						answer := answer
						switch {
						case how == "slow" && req.Method == http.MethodGet:
							time.Sleep(1500 * time.Millisecond)
						case how == "HEAD 502" && req.Method == http.MethodHead:
							answer = "502 Bad Gateway"
						}
						io.WriteString(c, "HTTP/1.1 "+answer+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
					}()
				}
			}()
			w := &walk{report: &Report{Target: "x"}, port: port, target: Target{Host: "127.0.0.1", IsAddr: true}}
			if strings.HasSuffix(how, "by name") {
				w.target = Target{Host: "localhost"}
			}
			w.service(context.Background(), "127.0.0.1", evidence{})
			tlsRow, app := w.report.layer(LayerTLS), w.report.layer(LayerApp)
			if tlsRow.Status != want.tls || app.Status != want.app {
				t.Errorf("TLS %v (%s), APP %v (%s)", tlsRow.Status, tlsRow.Detail, app.Status, app.Detail)
			}
			if name == "itself" && !strings.Contains(tlsRow.Verdict, "proxy") {
				t.Errorf("a plain port behind a TLS proxy looks the same: %q", tlsRow.Verdict)
			}
		})
	}
}
