package why

import (
	"fmt"
	"strings"
	"testing"
)

func TestPickFamily(t *testing.T) {
	dual := []string{"2001:db8::1", "2001:db8::2", "192.0.2.1", "192.0.2.2"}
	yes := func(string) bool { return true }
	no := func(string) bool { return false }

	// With a v6 route, applications try IPv6 first — so does narc, and IPv4 is
	// checked alongside.
	if pick, alt := pickFamily(dual, yes); pick != "2001:db8::1" || alt != "192.0.2.1" {
		t.Errorf("routable v6: got %s / %s", pick, alt)
	}
	// Order from the resolver does not matter.
	if pick, alt := pickFamily([]string{"192.0.2.1", "2001:db8::1"}, yes); pick != "2001:db8::1" || alt != "192.0.2.1" {
		t.Errorf("v4-first resolver: got %s / %s", pick, alt)
	}
	// No v6 route: nothing here can use IPv6, so it is neither walked nor
	// reported broken.
	if pick, alt := pickFamily(dual, no); pick != "192.0.2.1" || alt != "" {
		t.Errorf("no v6 route: got %s / %s", pick, alt)
	}
	// No IPv4 on this host: that is no fault of the target's IPv4 (F147).
	only6 := func(ip string) bool { return ip == "2001:db8::1" }
	if pick, alt := pickFamily(dual, only6); pick != "2001:db8::1" || alt != "" {
		t.Errorf("no v4 route: got %s / %s", pick, alt)
	}
	if pick, alt := pickFamily([]string{"2001:db8::1"}, no); pick != "2001:db8::1" || alt != "" {
		t.Errorf("v6-only: got %s / %s", pick, alt)
	}
}

func TestDNSDetailCountsInsteadOfListing(t *testing.T) {
	var addrs []string
	for i := 0; i < 8; i++ {
		addrs = append(addrs, fmt.Sprintf("2001:db8::%x", i+10), fmt.Sprintf("192.0.2.%d", i+1))
	}
	got := dnsDetail("2001:db8::a", addrs)
	if got != "2001:db8::a (8 IPv6 · 8 IPv4)" {
		t.Errorf("got %q", got)
	}
	if got := dnsDetail("192.0.2.1", []string{"192.0.2.1"}); got != "192.0.2.1" {
		t.Errorf("single address: got %q", got)
	}
	if got := dnsDetail("192.0.2.1", []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}); got != "192.0.2.1 (+2 more IPv4)" {
		t.Errorf("v4 only: got %q", got)
	}
}

// The case this exists for: IPv6 is advertised and dead, IPv4 works, and every
// client here stalls before falling back. It is a warning with its own
// sentence, not a generic "L3 needs attention".
func TestBrokenPreferredFamilyIsTheVerdict(t *testing.T) {
	w := &walk{report: &Report{Target: "dual.lab:8080", Addresses: []string{"2001:db8::5", "10.77.0.1"}},
		target: Target{Host: "dual.lab", Port: 8080}}
	w.add(Layer{Name: LayerDNS, Status: OK, Detail: "2001:db8::5"})
	w.add(Layer{Name: LayerL3, Status: OK})
	w.add(Layer{Name: LayerL4, Status: OK})
	w.familyFinding("2001:db8::5", "10.77.0.1", true)

	l3 := w.report.layer(LayerL3)
	if l3.Status != Degraded || l3.Finding == nil || l3.Finding.Remedy == "" {
		t.Fatalf("L3 = %+v", l3)
	}
	culprit, sentence := verdict(w.report)
	if culprit != "" {
		t.Errorf("nothing is down, so there is no culprit; got %q", culprit)
	}
	for _, want := range []string{"works over IPv4 but not over IPv6", "stall", "2001:db8::5"} {
		if !strings.Contains(sentence, want) {
			t.Errorf("verdict %q lacks %q", sentence, want)
		}
	}
	if !strings.HasPrefix(w.report.layer(LayerDNS).Detail, "10.77.0.1") {
		t.Errorf("DNS row should name the address walked: %q", w.report.layer(LayerDNS).Detail)
	}
}

// F147: a network that drops only ping is still reached.
func TestAFamilyIsAskedByPortWhenPingIsDropped(t *testing.T) {
	for _, open := range [][]int{{80}, nil} {
		got := reachesWithoutPort(t.Context(), false, nil, func() ([]int, error) { return open, nil })
		if got.answered != (open != nil) {
			t.Errorf("open %v: %+v", open, got)
		}
	}
}
