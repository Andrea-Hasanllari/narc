package path

import (
	"strings"
	"testing"
)

// classifyMTU decides whether a path is fine, merely narrow, or blackholed.
// The middle case matters: a smaller path MTU that a hop *tells you about* is
// normal on tunnels and PPPoE, and calling that a blackhole would fire this
// warning on a large fraction of the internet.
func TestClassifyMTU(t *testing.T) {
	tests := []struct {
		name          string
		in            MTU
		wantBlackhole bool
		wantDetail    string // substring
	}{
		{
			name: "path carries the full interface MTU",
			in:   MTU{Probed: true, Interface: 1500, Measured: 1500},
		},
		{
			// The failure this package exists for: big packets vanish, nothing
			// explains why.
			name:          "silent drop above a smaller size is a blackhole",
			in:            MTU{Probed: true, Interface: 1500, Measured: 1284},
			wantBlackhole: true,
			wantDetail:    "vanish and nothing reports why",
		},
		{
			// Same measurement, but a hop sent frag-needed. PMTU discovery is
			// working; this is a tunnel, not an outage.
			name:       "a signalled smaller MTU is not a blackhole",
			in:         MTU{Probed: true, Interface: 1500, Measured: 1400, Signalled: 1400},
			wantDetail: "signalled correctly by a hop",
		},
		{
			// Never claim a blackhole from a measurement that didn't happen.
			name: "unprobed says nothing",
			in:   MTU{Interface: 1500},
		},
		{
			name: "probed but nothing measured says nothing",
			in:   MTU{Probed: true, Interface: 1500, Measured: 0},
		},
		{
			// A jumbo-frame interface whose path carries even more shouldn't be
			// reported as constricted.
			name: "measured above interface is still fine",
			in:   MTU{Probed: true, Interface: 1500, Measured: 9000},
		},
		{
			// Loopback advertises 65536, one byte more than an IPv4 packet can
			// express. Comparing the measurement against the *advertised* value
			// called every loopback target a blackhole.
			name:       "a ceiling below the advertised interface MTU is not a constriction",
			in:         MTU{Probed: true, Interface: 65536, Ceiling: 65535, Measured: 65535},
			wantDetail: "above what an IP packet can hold",
		},
		{
			// The search stopped where this kernel stopped cooperating, not where
			// the path did. Blaming the network for a local limit is the same
			// class of error, and the one that cost a wrong verdict.
			name:       "a local send refusal is reported as untested, not as a blackhole",
			in:         MTU{Probed: true, Interface: 1500, Ceiling: 1500, Measured: 1284, Untestable: 1285},
			wantDetail: "this host refused to send anything larger",
		},
		{
			// ...but a local refusal well above the measurement doesn't excuse a
			// genuine silent drop below it.
			name:          "an unrelated untestable size does not suppress a real blackhole",
			in:            MTU{Probed: true, Interface: 1500, Ceiling: 1500, Measured: 1284, Untestable: 1450},
			wantBlackhole: true,
			wantDetail:    "vanish and nothing reports why",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyMTU(tc.in)
			if got.Blackhole != tc.wantBlackhole {
				t.Errorf("Blackhole = %v, want %v (detail %q)", got.Blackhole, tc.wantBlackhole, got.Detail)
			}
			if tc.wantDetail != "" && !strings.Contains(got.Detail, tc.wantDetail) {
				t.Errorf("Detail = %q, want it to contain %q", got.Detail, tc.wantDetail)
			}
		})
	}
}

// A resolver that didn't answer has no opinion. Counting silence as
// disagreement would fire on every host with a stale second nameserver.
func TestResolversDisagree(t *testing.T) {
	tests := []struct {
		name string
		in   []ResolverAnswer
		want bool
	}{
		{name: "none", in: nil},
		{
			name: "one resolver can't disagree",
			in:   []ResolverAnswer{{Server: "1.1.1.1", Addrs: []string{"10.0.0.5"}}},
		},
		{
			name: "agreement",
			in: []ResolverAnswer{
				{Server: "1.1.1.1", Addrs: []string{"10.0.0.5"}},
				{Server: "8.8.8.8", Addrs: []string{"10.0.0.5"}},
			},
		},
		{
			name: "genuine split-horizon disagreement",
			in: []ResolverAnswer{
				{Server: "1.1.1.1", Addrs: []string{"10.0.0.5"}},
				{Server: "8.8.8.8", Addrs: []string{"203.0.113.9"}},
			},
			want: true,
		},
		{
			name: "different address *sets* disagree",
			in: []ResolverAnswer{
				{Server: "1.1.1.1", Addrs: []string{"10.0.0.5"}},
				{Server: "8.8.8.8", Addrs: []string{"10.0.0.5", "10.0.0.6"}},
			},
			want: true,
		},
		{
			name: "a dead resolver is not a disagreement",
			in: []ResolverAnswer{
				{Server: "1.1.1.1", Addrs: []string{"10.0.0.5"}},
				{Server: "8.8.8.8", Err: "i/o timeout"},
			},
		},
		{
			name: "an empty answer is not a disagreement either",
			in: []ResolverAnswer{
				{Server: "1.1.1.1", Addrs: []string{"10.0.0.5"}},
				{Server: "8.8.8.8"},
			},
		},
		{
			name: "all dead",
			in: []ResolverAnswer{
				{Server: "1.1.1.1", Err: "i/o timeout"},
				{Server: "8.8.8.8", Err: "i/o timeout"},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolversDisagree(tc.in); got != tc.want {
				t.Errorf("resolversDisagree = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLastHopAndReached(t *testing.T) {
	// A path that stops: the last hop that *answered* is the useful one, not the
	// trailing silence.
	r := &Report{Hops: []Hop{
		{TTL: 1, IP: "192.168.1.1"},
		{TTL: 2, IP: "10.1.1.1"},
		{TTL: 3, Silent: true},
	}}
	last, ok := r.LastHop()
	if !ok || last.IP != "10.1.1.1" {
		t.Errorf("LastHop = %+v (%v), want 10.1.1.1", last, ok)
	}
	if r.Reached() {
		t.Error("Reached() = true, but no hop is the destination")
	}

	r = &Report{Hops: []Hop{{TTL: 1, IP: "192.168.1.1"}, {TTL: 2, IP: "10.0.0.5", Dest: true}}}
	if !r.Reached() {
		t.Error("Reached() = false, but a hop is marked Dest")
	}

	if _, ok := (&Report{}).LastHop(); ok {
		t.Error("LastHop on an empty report should report not-ok")
	}
	if _, ok := (&Report{Hops: []Hop{{TTL: 1, Silent: true}}}).LastHop(); ok {
		t.Error("a wholly silent path has no last hop")
	}
}

func TestIsName(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"db-prod.corp.lan", true},
		{"db-prod", true},
		{"10.0.0.5", false},
		{"::1", false},
		{"[::1]", false},
		{"", false},
	} {
		if got := isName(tc.in); got != tc.want {
			t.Errorf("isName(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// An IPv6 blackhole is the same verdict with different tools: the message that
// is missing is "packet too big", the headers are 20 bytes longer, and the
// clamp goes in ip6tables. An IPv4 remedy on an IPv6 path fixes nothing.
func TestMTUFamilyWording(t *testing.T) {
	v4 := classifyMTU(MTU{Family: "IPv4", Probed: true, Interface: 1500, Measured: 1284})
	v6 := classifyMTU(MTU{Family: "IPv6", Probed: true, Interface: 1500, Measured: 1284})
	if !v4.Blackhole || !v6.Blackhole {
		t.Fatalf("both should be blackholes: v4 %+v v6 %+v", v4, v6)
	}
	if !strings.Contains(v4.Detail, "fragmentation needed") || strings.Contains(v4.Detail, "ICMPv6") {
		t.Errorf("v4 detail = %q", v4.Detail)
	}
	if !strings.Contains(v6.Detail, "ICMPv6 'packet too big'") {
		t.Errorf("v6 detail = %q", v6.Detail)
	}
	if v4.MSS() != 1244 || v6.MSS() != 1224 {
		t.Errorf("MSS v4 %d v6 %d, want 1244 and 1224", v4.MSS(), v6.MSS())
	}
	if r := v4.Remedy(); !strings.Contains(r, "iptables -t mangle") || strings.Contains(r, "ip6tables") || !strings.Contains(r, "--set-mss 1244") {
		t.Errorf("v4 remedy = %q", r)
	}
	if r := v6.Remedy(); !strings.Contains(r, "ip6tables -t mangle") || !strings.Contains(r, "--set-mss 1224") || !strings.Contains(r, "ICMPv6 type 2") {
		t.Errorf("v6 remedy = %q", r)
	}
	// A JSON consumer from before the field existed sees no family, which must
	// keep reading as IPv4.
	if old := (MTU{Measured: 1284}); old.MSS() != 1244 {
		t.Errorf("no family: MSS %d, want the IPv4 1244", old.MSS())
	}
}
