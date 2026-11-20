//go:build linux

package path

import (
	"testing"
	"time"
)

// The error queue reports ICMP and ICMPv6 with different numbers for the same
// two facts the walk depends on. Reading a v6 "time exceeded" (type 3) as a v4
// "destination unreachable" (type 3) would end every IPv6 walk at hop 1.
func TestReplyKinds(t *testing.T) {
	tests := []struct {
		name    string
		r       reply
		unreach string
		tooBig  bool
	}{
		{"v4 time exceeded is a transit hop", reply{icmpTyp: 11}, "", false},
		{"v4 port unreachable", reply{icmpTyp: 3, code: 3}, "port unreachable", false},
		{"v4 fragmentation needed", reply{icmpTyp: 3, code: 4}, "fragmentation needed", true},
		{"v6 time exceeded is a transit hop", reply{v6: true, icmpTyp: 3}, "", false},
		{"v6 packet too big", reply{v6: true, icmpTyp: 2}, "", true},
		{"v6 no route", reply{v6: true, icmpTyp: 1, code: 0}, "no route to destination", false},
		{"v6 admin prohibited", reply{v6: true, icmpTyp: 1, code: 1}, "administratively prohibited", false},
		{"v6 reject route", reply{v6: true, icmpTyp: 1, code: 6}, "administratively prohibited", false},
		{"v6 port unreachable", reply{v6: true, icmpTyp: 1, code: 4}, "port unreachable", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tc.r.unreachable()
			if ok != (tc.unreach != "") || got != tc.unreach {
				t.Errorf("unreachable() = %q, %v; want %q", got, ok, tc.unreach)
			}
			if tc.r.tooBig() != tc.tooBig {
				t.Errorf("tooBig() = %v, want %v", tc.r.tooBig(), tc.tooBig)
			}
		})
	}
}

func TestProberFloorAndOverhead(t *testing.T) {
	p4, err := newProber("127.0.0.1")
	if err != nil {
		t.Skipf("no ICMP socket here: %v", err)
	}
	defer p4.close()
	if p4.v6 || p4.floor() != 576 || p4.overhead != 28 {
		t.Errorf("v4 prober: v6=%v floor=%d overhead=%d", p4.v6, p4.floor(), p4.overhead)
	}
	p6, err := newProber("::1")
	if err != nil {
		t.Skipf("no ICMPv6 socket here: %v", err)
	}
	defer p6.close()
	if !p6.v6 || p6.floor() != 1280 || p6.overhead != 48 {
		t.Errorf("v6 prober: v6=%v floor=%d overhead=%d", p6.v6, p6.floor(), p6.overhead)
	}
}

// Loopback is the one path every test host has in both families. The walk must
// arrive at hop 1, and the MTU probe must not call loopback a blackhole — it
// did once for IPv4, from the 65536 interface MTU.
func TestLoopbackBothFamilies(t *testing.T) {
	if testing.Short() {
		t.Skip("sends ICMP")
	}
	for _, ip := range []string{"127.0.0.1", "::1"} {
		t.Run(ip, func(t *testing.T) {
			if _, err := newProber(ip); err != nil {
				t.Skipf("no socket: %v", err)
			}
			o := DefaultOptions()
			o.ProbeTimeout = 300 * time.Millisecond
			hops, err := Trace(t.Context(), ip, o)
			if err != nil {
				t.Fatal(err)
			}
			if len(hops) != 1 || !hops[0].Dest {
				t.Fatalf("hops = %+v, want one hop at the destination", hops)
			}
			m, err := ProbeMTU(t.Context(), ip, o)
			if err != nil {
				t.Fatal(err)
			}
			if m.Blackhole || !m.Probed {
				t.Errorf("loopback MTU = %+v", m)
			}
		})
	}
}
