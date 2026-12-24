package why

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/hostdetail"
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
