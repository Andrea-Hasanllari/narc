package doctor

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sevTitles(fs []Finding) string {
	var t []string
	for _, f := range fs {
		t = append(t, f.Severity.String()+": "+f.Title)
	}
	return strings.Join(t, " | ")
}

func TestJudgeRoutes(t *testing.T) {
	lan := egress{iface: "wlan0", mtu: 1500}
	wg := egress{iface: "wg0", kind: "wireguard", mtu: 1420}
	cases := []struct {
		name string
		f    routeFacts
		want string // substring of the findings; "" means none
		ok   string // substring of the ok lines
	}{
		{"healthy", routeFacts{defaults: []defRoute{{"wlan0", "192.168.1.1", 600}}, v4: lan, v6: lan}, "", "leaves by wlan0, MTU 1500"},
		{"metrics differ is deliberate", routeFacts{defaults: []defRoute{{"eth0", "10.0.0.1", 100}, {"wlan0", "192.168.1.1", 600}}, v4: lan}, "", "IPv4"},
		{"same metric", routeFacts{defaults: []defRoute{{"eth0", "10.0.0.1", 100}, {"wlan0", "192.168.1.1", 100}}, v4: lan}, "WARNING: 2 default routes with the same metric (100)", ""},
		{"same iface twice is not two routes", routeFacts{defaults: []defRoute{{"eth0", "10.0.0.1", 100}, {"eth0", "10.0.0.2", 100}}, v4: lan}, "", ""},
		{"vpn leak", routeFacts{v4: wg, v6: lan}, "IPv4 goes through wg0 (wireguard), but IPv6 leaves by wlan0", ""},
		{"vpn for both", routeFacts{v4: wg, v6: wg}, "", "wg0 (wireguard), MTU 1420"},
		{"vpn, no ipv6", routeFacts{v4: wg}, "", "IPv4 to the internet leaves by wg0"},
		{"small LAN MTU", routeFacts{v4: egress{iface: "eth0", mtu: 1400}}, "INFO: eth0 carries your IPv4 with MTU 1400", ""},
		{"tunnel MTU is fine", routeFacts{v4: egress{iface: "ppp0", kind: "ppp", mtu: 1492}}, "", "ppp0 (ppp), MTU 1492"},
		{"ipv6 below 1280", routeFacts{v4: lan, v6: egress{iface: "tun9", kind: "tun", mtu: 1200}}, "CRITICAL: tun9 has MTU 1200, below the 1280", ""},
	}
	for _, c := range cases {
		fs, oks := judgeRoutes(c.f)
		got := sevTitles(fs)
		if c.want == "" && got != "" {
			t.Errorf("%s: unexpected %q", c.name, got)
		}
		if c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%s: findings %q, want %q", c.name, got, c.want)
		}
		if c.ok != "" && !strings.Contains(strings.Join(oks, " | "), c.ok) {
			t.Errorf("%s: ok lines %q, want %q", c.name, oks, c.ok)
		}
	}
}

func TestIfaceKind(t *testing.T) {
	dir := t.TempDir()
	old := sysNet
	sysNet = dir
	t.Cleanup(func() { sysNet = old })
	put := func(name, file, body string) {
		os.MkdirAll(filepath.Join(dir, name), 0o755)
		os.WriteFile(filepath.Join(dir, name, file), []byte(body), 0o644)
	}
	put("wg0", "uevent", "DEVTYPE=wireguard\nINTERFACE=wg0\n")
	put("wg0", "type", "65534\n")
	put("tun0", "type", "65534\n")
	put("tun0", "tun_flags", "0x1001\n")
	put("tap0", "type", "1\n")
	put("tap0", "tun_flags", "0x1002\n") // a tap carries Ethernet: not a tunnel
	put("wlan0", "uevent", "DEVTYPE=wlan\n")
	put("wlan0", "type", "1\n")
	put("ppp0", "type", "512\n")
	put("gre1", "type", "778\n")
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	for name, want := range map[string]string{"wg0": "wireguard", "tun0": "tun", "tap0": "", "wlan0": "", "ppp0": "ppp", "gre1": "tunnel"} {
		if got := ifaceKind(net.Interface{Name: name, HardwareAddr: mac}); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	// No sysfs for this namespace: the flags decide.
	if got := ifaceKind(net.Interface{Name: "nosys0"}); got != "tunnel" {
		t.Errorf("no hardware address: %q, want tunnel", got)
	}
	if got := ifaceKind(net.Interface{Name: "nosys1", HardwareAddr: mac}); got != "" {
		t.Errorf("ethernet without sysfs: %q, want LAN", got)
	}
}

// The real request path, against a local server playing each kind of network.
func TestPortalProbe(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		want    string // "" = clean
	}{
		{"clean", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }, ""},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://login.example/portal", http.StatusFound)
		}, "CRITICAL: you are behind a login page — the network redirects web requests to login.example"},
		{"rewritten", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("<html>Welcome</html>")) },
			"WARNING: something on the network answers for the internet"},
	}
	for _, c := range cases {
		srv := httptest.NewServer(c.handler)
		p := fetchProbe(context.Background(), srv.URL, nil)
		srv.Close()
		f, ok := judgePortal(p)
		if !ok {
			t.Fatalf("%s: no verdict: %v", c.name, p.err)
		}
		got := ""
		if f != nil {
			got = f.Severity.String() + ": " + f.Title
		}
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if p.date.IsZero() {
			t.Errorf("%s: Date header not read", c.name)
		}
	}
	// Nothing answering is the upstream check's to report, not a portal.
	if _, ok := judgePortal(fetchProbe(context.Background(), "http://127.0.0.1:1/", nil)); ok {
		t.Error("a refused connection produced a portal verdict")
	}
}

func TestJudgeClock(t *testing.T) {
	cases := []struct {
		name string
		f    clockFacts
		want string
	}{
		{"synced and right", clockFacts{known: true, synced: true, ref: true, offset: 300 * time.Millisecond}, ""},
		{"no daemon, right today", clockFacts{known: true, ref: true, offset: time.Second}, "INFO: nothing is keeping the clock in sync"},
		{"10 min behind", clockFacts{known: true, synced: true, ref: true, offset: -599700 * time.Millisecond}, "WARNING: the clock is 10 minutes behind"},
		{"3 h ahead", clockFacts{known: true, ref: true, offset: 3 * time.Hour}, "CRITICAL: the clock is 3 hours ahead"},
		{"no reference, synced", clockFacts{known: true, synced: true}, ""},
		{"90 s is within slack", clockFacts{known: true, synced: true, ref: true, offset: 90 * time.Second}, ""},
	}
	for _, c := range cases {
		got := ""
		if f := judgeClock(c.f); f != nil {
			got = f.Severity.String() + ": " + f.Title
		}
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// A clock wrong while claiming sync is pointed at its source, not told to turn sync on.
	f := judgeClock(clockFacts{known: true, synced: true, ref: true, offset: time.Hour * 5})
	if !strings.Contains(f.Remedy, "chronyc sources") {
		t.Errorf("remedy %q", f.Remedy)
	}
}

func TestUpstreamNamesTheTunnel(t *testing.T) {
	f := upstreamFacts{gate: gateUp, gateway: "192.168.1.1", tunnel4: "wg0 (wireguard)",
		v4: reach{tried: true}, v6: reach{tried: true, ok: true, via: "2606:4700:4700::1111"}}
	fs, _, _ := judgeUpstream(f)
	got := sevTitles(fs)
	if !strings.Contains(got, "IPv4 goes into wg0 (wireguard) and nothing comes back") || strings.Contains(got, "uplink") {
		t.Errorf("findings %q", got)
	}
	f.v6 = reach{}
	if fs, _, _ := judgeUpstream(f); !strings.Contains(sevTitles(fs), "CRITICAL: IPv4 goes into wg0") {
		t.Errorf("no IPv6 either: %q", sevTitles(fs))
	}
}

// BUG-12: with no gateway there is nothing to ping, and the tunnel is judged
// by whether traffic gets out — never as a dead gateway or a missing route.
func TestUpstreamPointToPoint(t *testing.T) {
	f := upstreamFacts{gate: gateNone, iface: "wg0", tunnel4: "wg0 (wireguard)",
		v4: reach{tried: true, ok: true, via: "1.1.1.1"}}
	fs, oks, skips := judgeUpstream(f)
	if len(fs) != 0 || len(skips) != 0 {
		t.Errorf("a working tunnel gave findings %q, skips %q", sevTitles(fs), skips)
	}
	if got := strings.Join(oks, " | "); !strings.Contains(got, "traffic goes straight out wg0") ||
		!strings.Contains(got, "internet reachable over IPv4") || strings.Contains(got, "gateway  ") {
		t.Errorf("oks %q", got)
	}
	f.v4 = reach{tried: true}
	fs, _, _ = judgeUpstream(f)
	if got := sevTitles(fs); !strings.Contains(got, "CRITICAL: IPv4 goes into wg0 (wireguard) and nothing comes back") {
		t.Errorf("a dead tunnel: %q", got)
	}
	f.tunnel4 = "" // ppp0 and the like: not a tunnel narc names
	fs, _, _ = judgeUpstream(f)
	if got := sevTitles(fs); !strings.Contains(got, "nothing beyond this host's network answers") || strings.Contains(got, "gateway") {
		t.Errorf("a dead point-to-point uplink: %q", got)
	}
}

func TestFineRTTNeverZero(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * time.Microsecond:   "<100µs",
		0:                       "0s",
		140 * time.Microsecond:  "100µs",
		4210 * time.Microsecond: "4.2ms",
	} {
		if got := FineRTT(d); got != want {
			t.Errorf("FineRTT(%s) = %q, want %q", d, got, want)
		}
	}
}

// F109: a host with only IPv6 was CRITICAL "no default route".
func TestAnIPv6OnlyHostIsJudgedOnItsIPv6(t *testing.T) {
	f := upstreamFacts{gate: gateNo4, iface: "eth0", v6: reach{tried: true, ok: true, via: "2001:db8::1"}}
	fs, oks, _ := judgeUpstream(f)
	if len(fs) != 1 || fs[0].Severity != Info || len(oks) != 1 {
		t.Errorf("working IPv6: %s, ok %v", sevTitles(fs), oks)
	}
	f.v6.ok = false
	fs, oks, _ = judgeUpstream(f)
	if len(fs) != 2 || fs[1].Severity != Warning || len(oks) != 0 {
		t.Errorf("dead IPv6: %s, ok %v", sevTitles(fs), oks)
	}
	f.proxy = "HTTPS_PROXY"
	if fs, _, _ = judgeUpstream(f); len(fs) != 2 || fs[1].Severity != Info {
		t.Errorf("behind a proxy: %s", sevTitles(fs))
	}
}
