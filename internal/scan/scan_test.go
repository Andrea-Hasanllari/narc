package scan

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// Options.Ping=false must actually skip ICMP. The original bug was that
// probeHost called pingHost unconditionally while --no-ping only set PingCount=0
// — and pro-bing's stop condition is `Count > 0 && sent >= Count`, so Count=0
// never terminated early and the "skip ping" flag pinged for the full timeout.
//
// A dead RFC5737 TEST-NET address with no ports to probe should therefore return
// promptly rather than burning Timeout in the pinger.
func TestProbeHostSkipsICMPWhenPingDisabled(t *testing.T) {
	o := DefaultOptions()
	o.Ping = false
	o.ResolveNames = false
	o.Ports = nil // nothing to dial, so ICMP is the only thing that could block
	o.Timeout = 2 * time.Second

	start := time.Now()
	h := probeHost(context.Background(), "192.0.2.1", o, make(chan struct{}, 8), &unsentProbes{})
	elapsed := time.Since(start)

	if h.ICMP {
		t.Error("ICMP reported despite Ping=false")
	}
	if elapsed > o.Timeout/2 {
		t.Errorf("took %v with Ping=false and no ports — ICMP was probed anyway", elapsed)
	}
}

// Ping and Privileged are orthogonal: disabling ICMP must not change the
// privilege mode, which is what the old --no-ping wiring conflated.
func TestPingAndPrivilegedAreIndependent(t *testing.T) {
	o := DefaultOptions()
	if !o.Ping {
		t.Error("DefaultOptions should ping")
	}
	o.Ping = false
	if !o.Privileged {
		t.Error("clearing Ping must not clear Privileged")
	}
}

func TestExpandCIDR(t *testing.T) {
	tests := []struct {
		name  string
		cidr  string
		max   int
		want  int    // expected address count
		first string // expected first address ("" = don't check)
		last  string
	}{
		{name: "bare IPv4", cidr: "10.0.0.5", want: 1, first: "10.0.0.5", last: "10.0.0.5"},
		{name: "bare IPv6", cidr: "2001:db8::1", want: 1, first: "2001:db8::1"},
		{name: "/32 is one host", cidr: "10.0.0.5/32", want: 1, first: "10.0.0.5"},
		// /31 and /32 have no network/broadcast to strip (RFC 3021).
		{name: "/31 keeps both", cidr: "10.0.0.4/31", want: 2, first: "10.0.0.4", last: "10.0.0.5"},
		{name: "/30 strips net+bcast", cidr: "10.0.0.4/30", want: 2, first: "10.0.0.5", last: "10.0.0.6"},
		{name: "/29 strips net+bcast", cidr: "10.0.0.0/29", want: 6, first: "10.0.0.1", last: "10.0.0.6"},
		{name: "/24 is 254 usable", cidr: "192.168.1.0/24", want: 254, first: "192.168.1.1", last: "192.168.1.254"},
		// A host bit set in the input must be masked down to the network.
		{name: "non-zero host bits", cidr: "192.168.1.77/24", want: 254, first: "192.168.1.1"},
		{name: "/16 at the default cap", cidr: "10.0.0.0/16", want: 65534},
		// IPv6 never strips: there is no broadcast address.
		{name: "IPv6 /126", cidr: "2001:db8::/126", want: 4, first: "2001:db8::"},
		{name: "IPv6 /120", cidr: "2001:db8::/120", want: 256},
		{name: "custom cap allows /22", cidr: "10.0.0.0/22", max: 1024, want: 1022},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ExpandCIDR(tc.cidr, tc.max)
			if err != nil {
				t.Fatalf("ExpandCIDR(%q, %d) = error %v", tc.cidr, tc.max, err)
			}
			if len(got) != tc.want {
				t.Fatalf("got %d addresses, want %d", len(got), tc.want)
			}
			if tc.first != "" && got[0].String() != tc.first {
				t.Errorf("first = %s, want %s", got[0], tc.first)
			}
			if tc.last != "" && got[len(got)-1].String() != tc.last {
				t.Errorf("last = %s, want %s", got[len(got)-1], tc.last)
			}
		})
	}
}

// The whole point of the size bound: these must fail fast, from the mask alone,
// without allocating. Before the bound existed, "10.0.0.0/8" allocated ~16.7M
// net.IP values and any wide IPv6 prefix looped until the OOM killer intervened.
func TestExpandCIDRRefusesOversizedPrefixes(t *testing.T) {
	tests := []struct {
		name string
		cidr string
		max  int
	}{
		{"IPv4 /8", "10.0.0.0/8", 0},
		{"IPv4 /2 typo", "10.0.0.0/2", 0},
		{"IPv4 /0", "0.0.0.0/0", 0},
		{"IPv6 /64", "2001:db8::/64", 0},
		{"IPv6 /0", "::/0", 0},
		{"IPv6 /32", "2001:db8::/32", 0},
		{"just over a custom cap", "10.0.0.0/23", 256},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ExpandCIDR(tc.cidr, tc.max)
			if err == nil {
				t.Fatalf("ExpandCIDR(%q, %d) accepted %d addresses, want an error",
					tc.cidr, tc.max, len(got))
			}
			// The error has to be actionable, not just non-nil: it must name the
			// limit and point at the way out.
			for _, want := range []string{"limit", "--max-hosts"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q missing %q", err, want)
				}
			}
		})
	}
}

func TestExpandCIDRRejectsGarbage(t *testing.T) {
	for _, cidr := range []string{"", "not-an-ip", "10.0.0.0/33", "10.0.0.0/-1", "10.0.0.256/24"} {
		if _, err := ExpandCIDR(cidr, 0); err == nil {
			t.Errorf("ExpandCIDR(%q) accepted invalid input", cidr)
		}
	}
}

func TestIncIP(t *testing.T) {
	tests := []struct{ in, want string }{
		{"10.0.0.1", "10.0.0.2"},
		{"10.0.0.255", "10.0.1.0"},   // carry across an octet
		{"10.0.255.255", "10.1.0.0"}, // carry twice
		{"2001:db8::ff", "2001:db8::100"},
	}
	for _, tc := range tests {
		ip := dupIP(net.ParseIP(tc.in))
		incIP(ip)
		if got := ip.String(); got != tc.want {
			t.Errorf("incIP(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestHostBitsFor(t *testing.T) {
	tests := []struct{ max, want int }{
		{1, 0}, {2, 1}, {3, 1}, {255, 7}, {256, 8}, {65536, 16},
	}
	for _, tc := range tests {
		if got := hostBitsFor(tc.max); got != tc.want {
			t.Errorf("hostBitsFor(%d) = %d, want %d", tc.max, got, tc.want)
		}
	}
}

func TestCountStr(t *testing.T) {
	tests := []struct {
		bits int
		want string
	}{
		{8, "256"}, {24, "16777216"}, {32, "4294967296"}, {64, "2^64"}, {128, "2^128"},
	}
	for _, tc := range tests {
		if got := countStr(tc.bits); got != tc.want {
			t.Errorf("countStr(%d) = %s, want %s", tc.bits, got, tc.want)
		}
	}
}
