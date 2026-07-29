//go:build linux

package doctor

import "testing"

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
	if ok1 && gw1 == "" {
		t.Error("defaultRoute reported ok with an empty gateway")
	}
	if supported, detail := RouteSupport(); !supported {
		t.Errorf("RouteSupport() should be true on linux, got %q", detail)
	}
}
