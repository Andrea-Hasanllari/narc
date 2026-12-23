//go:build linux

package path

import (
	"context"
	"errors"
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

// F110: a size that failed once was the limit, and a clean path a blackhole.
func TestSearchMTU(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		send  func(size, calls int) (probeResult, uint32)
		want  int
		black bool
		err   error
	}{
		{"every size fails its first try", context.Background(), func(_, calls int) (probeResult, uint32) {
			if calls == 1 {
				return probeLost, 0
			}
			return probeReplied, 0
		}, 0, false, ErrLossy},
		{"one unlucky size", context.Background(), func(size, calls int) (probeResult, uint32) {
			if size == 1038 && calls == 1 {
				return probeLost, 0
			}
			return probeReplied, 0
		}, 1500, false, nil},
		{"a blackhole above 1280", context.Background(), func(size, _ int) (probeResult, uint32) {
			if size > 1280 {
				return probeLost, 0
			}
			return probeReplied, 0
		}, 1280, true, nil},
		{"a hop that says so", context.Background(), func(size, _ int) (probeResult, uint32) {
			if size > 1420 {
				return probeLost, 1420
			}
			return probeReplied, 0
		}, 1420, false, nil},
		{"a silent drop behind a hop that says so", context.Background(), func(size, _ int) (probeResult, uint32) {
			switch {
			case size > 1400:
				return probeLost, 1400
			case size > 1300:
				return probeLost, 0
			}
			return probeReplied, 0
		}, 1300, true, nil},
		{"two hops that say so", context.Background(), func(size, _ int) (probeResult, uint32) {
			switch {
			case size > 1400:
				return probeLost, 1400
			case size > 1300:
				return probeLost, 1300
			}
			return probeReplied, 0
		}, 1300, false, nil},
		{"out of time", cancelled, func(int, int) (probeResult, uint32) { return probeLost, 0 }, 0, false, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := map[int]int{}
			// ProbeMTU sends the full size first and keeps what a hop said to it.
			_, limit := tc.send(1500, 0)
			start := MTU{Interface: 1500, Ceiling: 1500, Signalled: int(limit)}
			m, err := searchMTU(tc.ctx, start, ip4Floor, func(size int) (probeResult, uint32) {
				calls[size]++
				return tc.send(size, calls[size])
			})
			if m.Measured != tc.want || m.Blackhole != tc.black || !errors.Is(err, tc.err) {
				t.Errorf("measured %d, blackhole %v, err %v", m.Measured, m.Blackhole, err)
			}
		})
	}
}

func TestLostAfterFollowsTheRoundTrip(t *testing.T) {
	const most = 700 * time.Millisecond
	for rtt, want := range map[time.Duration]time.Duration{
		100 * time.Microsecond: 200 * time.Millisecond,
		30 * time.Millisecond:  300 * time.Millisecond,
		600 * time.Millisecond: most,
	} {
		if got := lostAfter(rtt, most); got != want {
			t.Errorf("round trip %s: %s, want %s", rtt, got, want)
		}
	}
}
