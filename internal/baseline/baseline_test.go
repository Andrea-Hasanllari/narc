package baseline

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/nic"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

func link(name string, opts ...func(*nic.Link)) nic.Link {
	l := nic.Link{
		Name: name, MAC: "aa:bb:cc:00:00:01", MTU: 1500,
		Speed: 1000, SpeedKnown: true, Duplex: "full", DuplexKnown: true,
		AdminUp: true, Carrier: true,
	}
	for _, o := range opts {
		o(&l)
	}
	return l
}

func listener(proto, addr string, port int, unit string) conns.Socket {
	return conns.Socket{Proto: proto, LocalAddr: addr, LocalPort: port, State: "LISTEN", Unit: unit}
}

func capture(links []nic.Link, ls []conns.Socket, hosts []scan.Host) *Baseline {
	return Capture("t", "", "h", "v", links, ls, "10.0.0.0/24", hosts)
}

func find(r *Report, area string, kind Kind) (Change, bool) {
	for _, c := range r.Changes {
		if c.Area == area && c.Kind == kind {
			return c, true
		}
	}
	return Change{}, false
}

func TestNoDriftWhenNothingChanged(t *testing.T) {
	links := []nic.Link{link("eth0")}
	ls := []conns.Socket{listener("tcp", "0.0.0.0", 22, "sshd.service")}
	b := capture(links, ls, nil)

	r := b.Compare(links, ls, nil)
	if len(r.Changes) != 0 {
		t.Fatalf("identical posture produced drift: %+v", r.Changes)
	}
}

// The highest-value line this package prints.
func TestNewListenerIsReported(t *testing.T) {
	b := capture([]nic.Link{link("eth0")},
		[]conns.Socket{listener("tcp", "0.0.0.0", 22, "sshd.service")}, nil)

	r := b.Compare([]nic.Link{link("eth0")}, []conns.Socket{
		listener("tcp", "0.0.0.0", 22, "sshd.service"),
		listener("tcp", "0.0.0.0", 48222, "mystery.service"),
	}, nil)

	c, ok := find(r, "listener", Appeared)
	if !ok {
		t.Fatalf("a new listening port was not reported: %+v", r.Changes)
	}
	if !strings.Contains(c.Subject, "48222") {
		t.Errorf("subject does not name the port: %q", c.Subject)
	}
	if c.Why == "" {
		t.Error("a new exposure must say why it matters")
	}
}

func TestVanishedListenerIsReported(t *testing.T) {
	b := capture(nil, []conns.Socket{
		listener("tcp", "0.0.0.0", 22, "sshd.service"),
		listener("tcp", "0.0.0.0", 502, "modbus.service"),
	}, nil)

	r := b.Compare(nil, []conns.Socket{listener("tcp", "0.0.0.0", 22, "sshd.service")}, nil)
	c, ok := find(r, "listener", Vanished)
	if !ok {
		t.Fatalf("a service that stopped was not reported: %+v", r.Changes)
	}
	if !strings.Contains(c.Subject, "502") {
		t.Errorf("subject does not name the port: %q", c.Subject)
	}
}

// Binding the same port on a wider address is an exposure change, not a
// no-change. This is the case a naive port-number comparison misses, and it is
// the difference between "internal only" and "the whole plant network".
func TestServiceMovingToAWiderAddressIsDrift(t *testing.T) {
	b := capture(nil, []conns.Socket{listener("tcp", "127.0.0.1", 8080, "app.service")}, nil)
	r := b.Compare(nil, []conns.Socket{listener("tcp", "0.0.0.0", 8080, "app.service")}, nil)

	if _, ok := find(r, "listener", Appeared); !ok {
		t.Errorf("a service moving from loopback to all-interfaces was not reported: %+v", r.Changes)
	}
	if _, ok := find(r, "listener", Vanished); !ok {
		t.Errorf("the old loopback binding was not reported as gone: %+v", r.Changes)
	}
}

// Same port, different program answering on it.
func TestListenerOwnerChangeIsReported(t *testing.T) {
	b := capture(nil, []conns.Socket{listener("tcp", "0.0.0.0", 502, "modbus-old.service")}, nil)
	r := b.Compare(nil, []conns.Socket{listener("tcp", "0.0.0.0", 502, "modbus-new.service")}, nil)

	c, ok := find(r, "listener", Changed)
	if !ok {
		t.Fatalf("owner change not reported: %+v", r.Changes)
	}
	if !strings.Contains(c.Detail, "modbus-old.service") || !strings.Contains(c.Detail, "modbus-new.service") {
		t.Errorf("detail should name both owners: %q", c.Detail)
	}
}

func TestLinkChanges(t *testing.T) {
	base := []nic.Link{link("eth0")}

	t.Run("speed downshift explains the usual cause", func(t *testing.T) {
		b := capture(base, nil, nil)
		r := b.Compare([]nic.Link{link("eth0", func(l *nic.Link) { l.Speed = 100 })}, nil, nil)
		c, ok := find(r, "link", Changed)
		if !ok {
			t.Fatalf("speed change not reported: %+v", r.Changes)
		}
		if !strings.Contains(c.Why, "cable") {
			t.Errorf("a downshift should point at the cable: %q", c.Why)
		}
	})

	t.Run("MAC change means different hardware", func(t *testing.T) {
		b := capture(base, nil, nil)
		r := b.Compare([]nic.Link{link("eth0", func(l *nic.Link) { l.MAC = "aa:bb:cc:00:00:99" })}, nil, nil)
		if _, ok := find(r, "link", Changed); !ok {
			t.Fatalf("MAC change not reported: %+v", r.Changes)
		}
	})

	t.Run("an interface that vanished", func(t *testing.T) {
		b := capture(base, nil, nil)
		r := b.Compare(nil, nil, nil)
		if _, ok := find(r, "link", Vanished); !ok {
			t.Fatalf("removed interface not reported: %+v", r.Changes)
		}
	})
}

// The question narc nic structurally cannot answer: it only ever compares two
// samples seconds apart, so a cable degrading over months is invisible to it.
func TestWireErrorGrowthSinceBaseline(t *testing.T) {
	before := link("eth0", func(l *nic.Link) { l.Stats.RxCRCErrors = 10 })
	after := link("eth0", func(l *nic.Link) { l.Stats.RxCRCErrors = 4_000_010 })

	b := capture([]nic.Link{before}, nil, nil)
	r := b.Compare([]nic.Link{after}, nil, nil)

	c, ok := find(r, "link", Grown)
	if !ok {
		t.Fatalf("counter growth not reported: %+v", r.Changes)
	}
	if !strings.Contains(c.Detail, "4000000") {
		t.Errorf("detail should report the growth, not the total: %q", c.Detail)
	}
}

// A counter that went backwards is a driver reload or a reboot, not negative
// errors. Reporting it as growth would produce an absurd number.
func TestCounterResetIsNotGrowth(t *testing.T) {
	before := link("eth0", func(l *nic.Link) { l.Stats.RxCRCErrors = 5000; l.CarrierChanges = 40 })
	after := link("eth0", func(l *nic.Link) { l.Stats.RxCRCErrors = 3; l.CarrierChanges = 1 })

	b := capture([]nic.Link{before}, nil, nil)
	r := b.Compare([]nic.Link{after}, nil, nil)

	if c, ok := find(r, "link", Grown); ok {
		t.Errorf("a counter reset was reported as growth: %q", c.Detail)
	}
}

func TestNetworkFactsChange(t *testing.T) {
	b := capture(nil, nil, nil)
	b.Location.Gateway = "10.0.0.1"
	b.Location.Resolvers = []string{"10.0.0.53"}

	now := capture(nil, nil, nil)
	now.Location.Gateway = "10.0.0.254"
	now.Location.Resolvers = []string{"10.0.0.53"}

	// Compare re-captures the current location itself, so drive the comparison
	// directly to keep the test independent of the host it runs on.
	r := &Report{Age: "just now"}
	b.compareLocation(now, r, Temporal, nil)

	c, ok := find(r, "network", Changed)
	if !ok {
		t.Fatalf("gateway change not reported: %+v", r.Changes)
	}
	if !strings.Contains(c.Detail, "10.0.0.1") || !strings.Contains(c.Detail, "10.0.0.254") {
		t.Errorf("detail should show both: %q", c.Detail)
	}
}

// Resolver order is not a change. DHCP hands them back in whatever order it
// likes, and reporting a reshuffle as drift would cry wolf on every renewal.
func TestResolverReorderIsNotDrift(t *testing.T) {
	b := capture(nil, nil, nil)
	b.Location.Resolvers = []string{"10.0.0.53", "10.0.0.54"}
	now := capture(nil, nil, nil)
	now.Location.Resolvers = []string{"10.0.0.54", "10.0.0.53"}
	now.Location.Gateway = b.Location.Gateway
	now.Location.Subnet = b.Location.Subnet

	r := &Report{}
	b.compareLocation(now, r, Temporal, nil)
	if len(r.Changes) != 0 {
		t.Errorf("a reordered resolver list was reported as drift: %+v", r.Changes)
	}
}

func TestSweepHostAppearedAndVanished(t *testing.T) {
	was := []scan.Host{
		{IP: "10.0.0.5", Alive: true, MAC: "aa:bb:cc:00:00:05"},
		{IP: "10.0.0.6", Alive: true, MAC: "aa:bb:cc:00:00:06"},
	}
	now := []scan.Host{
		{IP: "10.0.0.5", Alive: true, MAC: "aa:bb:cc:00:00:05"},
		{IP: "10.0.0.9", Alive: true, MAC: "aa:bb:cc:00:00:09"},
	}
	b := capture(nil, nil, was)
	r := b.Compare(nil, nil, now)

	app, ok := find(r, "host", Appeared)
	if !ok || app.Subject != "10.0.0.9" {
		t.Errorf("new host not reported: %+v", r.Changes)
	}
	van, ok := find(r, "host", Vanished)
	if !ok || van.Subject != "10.0.0.6" {
		t.Errorf("vanished host not reported: %+v", r.Changes)
	}
}

// The recorded decision, enforced: reachability is not drift. A host that
// dropped a ping under load must not flip drift every run.
func TestReachabilityFlapIsNotDrift(t *testing.T) {
	was := []scan.Host{{IP: "10.0.0.5", Alive: true, MAC: "aa:bb:cc:00:00:05", ICMP: true, RTT: time.Millisecond}}
	now := []scan.Host{{IP: "10.0.0.5", Alive: true, MAC: "aa:bb:cc:00:00:05", ICMP: false, RTT: 0, Loss: 1}}

	b := capture(nil, nil, was)
	r := b.Compare(nil, nil, now)
	for _, c := range r.Changes {
		if c.Area == "host" {
			t.Errorf("an ICMP flap was reported as drift: %+v", c)
		}
	}
}

// A comparison narc could not make must be visible, or a short change list
// reads as "nothing drifted" when it means "narc only looked at half of it".
func TestMissingSweepIsRecordedAsUnchecked(t *testing.T) {
	b := capture(nil, nil, []scan.Host{{IP: "10.0.0.5", Alive: true}})
	r := b.Compare(nil, nil, nil) // no sweep now

	if len(r.Unchecked) == 0 {
		t.Fatal("a baseline with hosts compared without a sweep said nothing about it")
	}
	if !strings.Contains(r.Unchecked[0], "--sweep") {
		t.Errorf("unchecked note should say how to fix it: %q", r.Unchecked[0])
	}
	for _, c := range r.Changes {
		if c.Area == "host" {
			t.Errorf("hosts were reported as vanished when narc simply didn't look: %+v", c)
		}
	}
}

func TestBaselineWithoutSweepSaysSo(t *testing.T) {
	b := capture(nil, nil, nil)
	r := b.Compare(nil, nil, []scan.Host{{IP: "10.0.0.5", Alive: true}})
	if len(r.Unchecked) == 0 {
		t.Fatal("comparing a sweep against a baseline that has none said nothing")
	}
}

// Exposure sorts above everything else: it is what a reader most needs on the
// one screen this command gets.
func TestExposureSortsFirst(t *testing.T) {
	b := capture([]nic.Link{link("eth0")},
		[]conns.Socket{listener("tcp", "0.0.0.0", 22, "sshd.service")}, nil)
	r := b.Compare(
		[]nic.Link{link("eth0", func(l *nic.Link) { l.MTU = 1400 })},
		[]conns.Socket{
			listener("tcp", "0.0.0.0", 22, "sshd.service"),
			listener("tcp", "0.0.0.0", 48222, "mystery.service"),
		}, nil)

	if len(r.Changes) < 2 {
		t.Fatalf("expected both a listener and a link change: %+v", r.Changes)
	}
	if r.Changes[0].Area != "listener" {
		t.Errorf("exposure is not first: %+v", r.Changes)
	}
}

func TestValidName(t *testing.T) {
	for _, bad := range []string{"", "../etc/passwd", "a/b", ".", "..", "has space", strings.Repeat("x", 65)} {
		if err := ValidName(bad); err == nil {
			t.Errorf("ValidName(%q) accepted a name it should reject", bad)
		}
	}
	for _, good := range []string{"default", "pre-upgrade", "line_3", "2026.08.01"} {
		if err := ValidName(good); err != nil {
			t.Errorf("ValidName(%q) rejected a reasonable name: %v", good, err)
		}
	}
}

// Two machines are supposed to have different MACs and different lifetime error
// counts. Reporting those would bury the differences that actually explain why
// one works and the other doesn't.
func TestPeerModeSuppressesWhatMachinesLegitimatelyDiffer(t *testing.T) {
	a := capture([]nic.Link{link("eth0", func(l *nic.Link) {
		l.MAC = "aa:bb:cc:00:00:01"
		l.Stats.RxCRCErrors = 10
		l.CarrierChanges = 2
	})}, nil, nil)
	b := capture([]nic.Link{link("eth0", func(l *nic.Link) {
		l.MAC = "aa:bb:cc:99:99:99" // different card
		l.Stats.RxCRCErrors = 900_000
		l.CarrierChanges = 40
	})}, nil, nil)

	r := a.ComparePeer(b)
	for _, c := range r.Changes {
		if c.Kind == Grown {
			t.Errorf("counter growth reported between two machines: %+v", c)
		}
		if strings.Contains(c.Detail, "MAC") {
			t.Errorf("MAC difference reported between two machines: %+v", c)
		}
	}
	if r.Mode != "peer" {
		t.Errorf("mode = %q, want peer", r.Mode)
	}
}

// The same differences are still reported in temporal mode, where they mean
// something. This is what stops the peer suppression from silently weakening
// drift.
func TestTemporalModeStillReportsMACAndCounters(t *testing.T) {
	a := capture([]nic.Link{link("eth0", func(l *nic.Link) { l.Stats.RxCRCErrors = 10 })}, nil, nil)
	r := a.Compare([]nic.Link{link("eth0", func(l *nic.Link) {
		l.MAC = "aa:bb:cc:99:99:99"
		l.Stats.RxCRCErrors = 900_000
	})}, nil, nil)

	if _, ok := find(r, "link", Grown); !ok {
		t.Error("temporal mode stopped reporting counter growth")
	}
	if r.Mode != "temporal" {
		t.Errorf("mode = %q, want temporal", r.Mode)
	}
}

// The comparison peer mode exists for: one machine runs a service the other
// doesn't.
func TestPeerModeReportsServiceDifferences(t *testing.T) {
	a := capture(nil, []conns.Socket{
		listener("tcp", "0.0.0.0", 22, "sshd.service"),
		listener("tcp", "0.0.0.0", 502, "modbus.service"),
	}, nil)
	b := capture(nil, []conns.Socket{listener("tcp", "0.0.0.0", 22, "sshd.service")}, nil)

	r := a.ComparePeer(b)
	c, ok := find(r, "listener", Vanished)
	if !ok {
		t.Fatalf("a service present on only one machine was not reported: %+v", r.Changes)
	}
	if !strings.Contains(c.Subject, "502") {
		t.Errorf("subject does not name the port: %q", c.Subject)
	}
	// The explanation has to be peer-shaped, not drift-shaped.
	if strings.Contains(c.Why, "signed off") {
		t.Errorf("peer comparison used drift wording: %q", c.Why)
	}
}

// F118: a table that the SSH user may not read made every service in it "gone".
func TestWhatWasNotReadIsNotADifference(t *testing.T) {
	a := capture([]nic.Link{link("eth0")}, []conns.Socket{listener("tcp", "0.0.0.0", 22, ""), listener("tcp6", "::", 443, "")}, nil)
	b := capture(nil, []conns.Socket{listener("tcp", "0.0.0.0", 22, "")}, nil)
	b.Unread, b.Limits = []string{"tcp6", PartLinks}, []string{"no permission"}
	for name, r := range map[string]*Report{"peer": a.ComparePeer(b), "peer, other way": b.ComparePeer(a), "temporal": a.CompareCaptured(b)} {
		if len(r.Changes) != 0 || !strings.Contains(strings.Join(r.Unchecked, " "), "no permission") {
			t.Errorf("%s: changes %+v, unchecked %q", name, r.Changes, r.Unchecked)
		}
	}
}

func TestADamagedBaselineIsNotAMissingOne(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	if _, err := Load("x"); !errors.Is(err, ErrNone) {
		t.Errorf("missing: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path("x")), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("x"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("x"); err == nil || errors.Is(err, ErrNone) {
		t.Errorf("damaged: %v", err)
	}
}

func TestTwoRemoteHostsBehindDifferentGateways(t *testing.T) {
	a, b := capture(nil, nil, nil), capture(nil, nil, nil)
	a.Source, a.Location = "one.example", doctor.Location{Gateway: "192.0.2.1", Resolvers: []string{"192.0.2.53"}}
	b.Source, b.Location = "two.example", doctor.Location{Gateway: "192.0.2.2"}
	b.Unread = []string{PartResolvers}
	r := a.ComparePeer(b)
	if len(r.Changes) != 1 || r.Changes[0].Subject != "default gateway" {
		t.Errorf("got %+v", r.Changes)
	}
}
