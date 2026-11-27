package conflict

import (
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

func nb(ip, mac, dev string) scan.Neighbor {
	return scan.Neighbor{IP: ip, MAC: mac, Device: dev, Flags: 0x02} // ATF_COM
}

// series turns per-sample neighbour tables into timed samples.
func series(tables ...[]scan.Neighbor) []Sample {
	t0 := time.Now()
	var out []Sample
	for i, tb := range tables {
		out = append(out, Sample{At: t0.Add(time.Duration(i) * time.Second), Neighbors: tb})
	}
	return out
}

func opts() Options {
	return Options{Iface: "eth0", Subnet: "10.9.9.0/24", LocalIPs: []string{"10.9.9.1"}}
}

func find(r *Report, kind string) (Finding, bool) {
	for _, f := range r.Findings {
		if f.Kind == kind {
			return f, true
		}
	}
	return Finding{}, false
}

func TestQuietSegmentHasNoFindings(t *testing.T) {
	r := Analyze(series(
		[]scan.Neighbor{nb("10.9.9.50", "52:54:00:aa:00:01", "eth0")},
		[]scan.Neighbor{nb("10.9.9.50", "52:54:00:aa:00:01", "eth0")},
	), opts())
	if len(r.Findings) != 0 {
		t.Fatalf("a stable segment produced findings: %+v", r.Findings)
	}
}

// The finding the package exists for.
func TestDuplicateAddressIsCritical(t *testing.T) {
	r := Analyze(series(
		[]scan.Neighbor{nb("10.9.9.50", "52:54:00:aa:00:01", "eth0")},
		[]scan.Neighbor{nb("10.9.9.50", "52:54:00:bb:00:02", "eth0")},
		[]scan.Neighbor{nb("10.9.9.50", "52:54:00:aa:00:01", "eth0")},
	), opts())

	f, ok := find(r, "duplicate-ip")
	if !ok {
		t.Fatalf("duplicate not detected: %+v", r.Findings)
	}
	if f.Severity != Critical {
		t.Errorf("severity = %v, want Critical", f.Severity)
	}
	if !strings.Contains(f.Evidence, "52:54:00:aa:00:01") || !strings.Contains(f.Evidence, "52:54:00:bb:00:02") {
		t.Errorf("evidence must name both claimants: %q", f.Evidence)
	}
}

// The false positive that would get this command switched off. A virtual
// address moving between routers is the redundancy working.
func TestVRRPFailoverIsNotADuplicate(t *testing.T) {
	cases := []struct{ from, to string }{
		{"00:00:5e:00:01:01", "00:00:5e:00:01:02"}, // VRRP, primary to backup
		{"00:00:0c:07:ac:0a", "00:00:0c:07:ac:0b"}, // HSRP
	}
	for _, tc := range cases {
		mac := tc.to
		r := Analyze(series(
			[]scan.Neighbor{nb("10.9.9.254", tc.from, "eth0")},
			[]scan.Neighbor{nb("10.9.9.254", tc.to, "eth0")},
		), opts())

		if _, ok := find(r, "duplicate-ip"); ok {
			t.Errorf("%s: a redundancy-protocol failover was reported as a duplicate", mac)
		}
		f, ok := find(r, "vrrp-failover")
		if !ok {
			t.Fatalf("%s: failover not recognised at all: %+v", mac, r.Findings)
		}
		if f.Severity != Info {
			t.Errorf("%s: severity = %v, want Info", mac, f.Severity)
		}
	}
}

// One address reachable through two different interfaces is multi-path, not two
// devices fighting. A duplicate is two MACs on the *same* wire.
func TestSameAddressOnTwoInterfacesIsNotADuplicate(t *testing.T) {
	r := Analyze(series([]scan.Neighbor{
		nb("10.9.9.50", "52:54:00:aa:00:01", "eth0"),
		nb("10.9.9.50", "52:54:00:bb:00:02", "eth1"),
	}), opts())

	if f, ok := find(r, "duplicate-ip"); ok {
		t.Errorf("multi-path was reported as a duplicate: %q", f.Evidence)
	}
}

// An incomplete entry means narc asked and nothing answered — it carries no MAC
// and must never be treated as a second claimant.
func TestIncompleteEntriesAreNotClaimants(t *testing.T) {
	incomplete := scan.Neighbor{IP: "10.9.9.50", MAC: "00:00:00:00:00:00", Device: "eth0", Flags: 0x0}
	r := Analyze(series(
		[]scan.Neighbor{nb("10.9.9.50", "52:54:00:aa:00:01", "eth0")},
		[]scan.Neighbor{incomplete},
		[]scan.Neighbor{nb("10.9.9.50", "52:54:00:aa:00:01", "eth0")},
	), opts())

	if f, ok := find(r, "duplicate-ip"); ok {
		t.Errorf("an incomplete ARP entry was counted as a claimant: %q", f.Evidence)
	}
}

func TestStolenLocalAddressIsCritical(t *testing.T) {
	r := Analyze(series([]scan.Neighbor{
		nb("10.9.9.1", "52:54:00:dd:00:04", "eth0"), // 10.9.9.1 is ours
	}), opts())

	f, ok := find(r, "address-stolen")
	if !ok {
		t.Fatalf("a neighbour answering for our own address was not reported: %+v", r.Findings)
	}
	if f.Severity != Critical {
		t.Errorf("severity = %v, want Critical", f.Severity)
	}
	if !strings.Contains(f.Remedy, "52:54:00:dd:00:04") {
		t.Errorf("remedy should name the offending MAC so it can be traced: %q", f.Remedy)
	}
}

func TestForeignSubnetIsReported(t *testing.T) {
	r := Analyze(series([]scan.Neighbor{
		nb("10.9.9.50", "52:54:00:aa:00:01", "eth0"),
		nb("192.168.7.20", "52:54:00:cc:00:03", "eth0"),
	}), opts())

	f, ok := find(r, "foreign-subnet")
	if !ok {
		t.Fatalf("an off-subnet neighbour was not reported: %+v", r.Findings)
	}
	if f.Severity != Warning {
		t.Errorf("severity = %v, want Warning", f.Severity)
	}
	if strings.Contains(f.Evidence, "10.9.9.50") {
		t.Errorf("an on-subnet neighbour was included as foreign: %q", f.Evidence)
	}
}

// BUG-14: with `default dev eth0` this host ARPs for the internet itself, and
// the router's proxy ARP answers every one with its own MAC. That is the route
// working, not a second network on the wire. A static on-link route is the same.
// A stranger outside every on-link route is still reported.
func TestForeignSubnetRespectsOnLinkRoutes(t *testing.T) {
	proxied := []scan.Neighbor{
		nb("1.1.1.1", "9a:55:9a:55:9a:55", "eth0"),
		nb("8.8.8.8", "9a:55:9a:55:9a:55", "eth0"),
	}
	o := opts()
	o.OnLink = []string{"10.9.9.0/24", "0.0.0.0/0"}
	r := Analyze(series(proxied), o)
	if f, ok := find(r, "foreign-subnet"); ok {
		t.Errorf("an on-link default read as a netmask conflict: %+v", f)
	}
	if _, ok := find(r, "shared-mac"); !ok {
		t.Error("the proxy ARP itself should still be noted")
	}

	o.OnLink = []string{"10.9.9.0/24", "172.16.0.0/12"} // static `172.16.0.0/12 dev eth0`
	r = Analyze(series(append(proxied, nb("172.20.1.5", "52:54:00:cc:00:04", "eth0"))), o)
	f, ok := find(r, "foreign-subnet")
	if !ok || strings.Contains(f.Evidence, "172.20.1.5") || !strings.Contains(f.Evidence, "1.1.1.1") {
		t.Errorf("only addresses outside every on-link route are strangers: %+v (found %v)", f, ok)
	}
}

// Neighbours learned on a different interface are on a different wire, so they
// say nothing about this one's netmask.
func TestForeignSubnetIgnoresOtherInterfaces(t *testing.T) {
	r := Analyze(series([]scan.Neighbor{
		nb("192.168.7.20", "52:54:00:cc:00:03", "eth1"),
	}), opts())
	if _, ok := find(r, "foreign-subnet"); ok {
		t.Error("a neighbour on another interface was judged against this interface's subnet")
	}
}

// Without knowing our own subnet, narc must say it didn't look rather than
// guess — the same discipline as bundle's unknowns.
func TestUnknownSubnetIsRecordedNotGuessed(t *testing.T) {
	o := opts()
	o.Subnet = ""
	r := Analyze(series([]scan.Neighbor{nb("192.168.7.20", "52:54:00:cc:00:03", "eth0")}), o)

	if _, ok := find(r, "foreign-subnet"); ok {
		t.Error("narc judged subnet membership with no subnet to judge against")
	}
	if len(r.Skipped) == 0 {
		t.Error("an unchecked comparison was not recorded")
	}
}

// Usually a router doing proxy ARP. Never more than a note.
func TestSharedMACIsOnlyANote(t *testing.T) {
	r := Analyze(series([]scan.Neighbor{
		nb("10.9.9.10", "52:54:00:ee:00:05", "eth0"),
		nb("10.9.9.11", "52:54:00:ee:00:05", "eth0"),
	}), opts())

	f, ok := find(r, "shared-mac")
	if !ok {
		t.Fatalf("shared MAC not reported: %+v", r.Findings)
	}
	if f.Severity != Info {
		t.Errorf("severity = %v, want Info — proxy ARP is legitimate", f.Severity)
	}
}

// An empty cache means narc has nothing to look at, which is not the same as
// finding nothing wrong.
func TestEmptyCacheSaysSoInsteadOfPassing(t *testing.T) {
	r := Analyze(series([]scan.Neighbor{}), opts())
	if len(r.Findings) != 0 {
		t.Errorf("findings from an empty cache: %+v", r.Findings)
	}
	if len(r.Skipped) == 0 {
		t.Fatal("an empty ARP cache reported as a clean result")
	}
	if !strings.Contains(r.Skipped[0], "narc subnet") {
		t.Errorf("should say how to populate the cache: %q", r.Skipped[0])
	}
}

func TestCriticalSortsFirst(t *testing.T) {
	r := Analyze(series(
		[]scan.Neighbor{
			nb("10.9.9.10", "52:54:00:ee:00:05", "eth0"),
			nb("10.9.9.11", "52:54:00:ee:00:05", "eth0"), // shared MAC: info
			nb("10.9.9.50", "52:54:00:aa:00:01", "eth0"),
		},
		[]scan.Neighbor{
			nb("10.9.9.50", "52:54:00:bb:00:02", "eth0"), // duplicate: critical
		},
	), opts())

	if len(r.Findings) < 2 {
		t.Fatalf("expected several findings: %+v", r.Findings)
	}
	if r.Findings[0].Severity != Critical {
		t.Errorf("worst finding is not first: %+v", r.Findings)
	}
}

func TestEveryFindingCarriesARemedy(t *testing.T) {
	r := Analyze(series(
		[]scan.Neighbor{
			nb("10.9.9.1", "52:54:00:dd:00:04", "eth0"),
			nb("192.168.7.20", "52:54:00:cc:00:03", "eth0"),
			nb("10.9.9.50", "52:54:00:aa:00:01", "eth0"),
		},
		[]scan.Neighbor{nb("10.9.9.50", "52:54:00:bb:00:02", "eth0")},
	), opts())

	if len(r.Findings) < 3 {
		t.Fatalf("expected several findings, got %+v", r.Findings)
	}
	for _, f := range r.Findings {
		if strings.TrimSpace(f.Remedy) == "" {
			t.Errorf("finding %q has no remedy", f.Title)
		}
		if strings.TrimSpace(f.Evidence) == "" {
			t.Errorf("finding %q has no evidence", f.Title)
		}
	}
}
