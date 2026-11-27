//go:build linux

package doctor

import (
	"reflect"
	"testing"
)

// /proc/net/route writes addresses as little-endian hex, the same way
// /proc/net/tcp does — getting the byte order wrong yields a plausible-looking
// but completely wrong gateway, which is the worst kind of bug in a diagnostic.
func TestDecodeLEHexIP(t *testing.T) {
	tests := []struct {
		hex  string
		want string
		ok   bool
	}{
		{"0102A8C0", "192.168.2.1", true},   // 192.168.2.1
		{"FE01A8C0", "192.168.1.254", true}, // 192.168.1.254
		{"010011AC", "172.17.0.1", true},    // docker0
		{"00000000", "", false},             // no gateway (on-link route)
		{"zzzz", "", false},                 // garbage
		{"", "", false},
	}
	for _, tc := range tests {
		got, ok := decodeLEHexIP(tc.hex)
		if ok != tc.ok {
			t.Errorf("decodeLEHexIP(%q) ok = %v, want %v", tc.hex, ok, tc.ok)
			continue
		}
		if got != tc.want {
			t.Errorf("decodeLEHexIP(%q) = %q, want %q", tc.hex, got, tc.want)
		}
	}
}

// defaultRoute reads the real routing table. It must never panic, and on a host
// with connectivity it should agree with itself across calls.
func TestDefaultRouteIsStable(t *testing.T) {
	iface1, gw1, ok1 := defaultRoute()
	iface2, gw2, ok2 := defaultRoute()
	if ok1 != ok2 || iface1 != iface2 || gw1 != gw2 {
		t.Errorf("defaultRoute not stable: (%q,%q,%v) then (%q,%q,%v)",
			iface1, gw1, ok1, iface2, gw2, ok2)
	}
	if ok1 && iface1 == "" {
		t.Error("defaultRoute reported ok with no interface")
	}
	if supported, detail := RouteSupport(); !supported {
		t.Errorf("RouteSupport() should be true on linux, got %q", detail)
	}
}

// BUG-12: a default route with no gateway (`default dev wg0`) is a default
// route. Reading it as "no route" made doctor say "no default route on this
// host" — CRITICAL — on every host whose only way out is a tunnel.
func TestParseDefaultRoutes4(t *testing.T) {
	const table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"tun0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n" + // default dev tun0
		"tun0\t0000080A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" + // 10.8.0.0/24, not a default
		"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" + // default via 192.168.1.1 metric 100
		"eth1\t00000000\t0102A8C0\t0002\t0\t0\t5\t00000000\t0\t0\t0\n" + // not RTF_UP
		"eth2\t00000000\t0103A8C0\t0003\t0\t0\t0\t000000FF\t0\t0\t0\n" // destination 0, mask /8: not a default
	got := parseDefaultRoutes4(table)
	want := []defRoute{{iface: "tun0", gw: "", metric: 0}, {iface: "eth0", gw: "192.168.1.1", metric: 100}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseDefaultRoutes4 = %+v, want %+v", got, want)
	}
	if iface, gw, ok := pickDefault(got); !ok || iface != "tun0" || gw != "" {
		t.Errorf("pickDefault = (%q, %q, %v), want the gatewayless tun0 (metric 0)", iface, gw, ok)
	}
	if iface, gw, ok := pickDefault(got[1:]); !ok || iface != "eth0" || gw != "192.168.1.1" {
		t.Errorf("pickDefault = (%q, %q, %v), want eth0 via 192.168.1.1", iface, gw, ok)
	}
	tie := []defRoute{{iface: "a", metric: 7}, {iface: "b", metric: 7}}
	if iface, _, _ := pickDefault(tie); iface != "a" {
		t.Errorf("a tie went to %q, want the first listed", iface)
	}
	if _, _, ok := pickDefault(nil); ok {
		t.Error("no routes reported a default")
	}
}
