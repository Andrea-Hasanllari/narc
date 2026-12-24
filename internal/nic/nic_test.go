package nic

import (
	"strings"
	"testing"
	"time"
)

// mk builds a two-sample report by hand so the judgement can be exercised
// against counter movements that no laptop will ever produce on demand — a
// failing cable and a duplex mismatch being the two that matter most and the
// two that cannot be staged in software.
func mk(t *testing.T, first, second Link) *Report {
	t.Helper()
	return mkRouted(t, first, second, nil)
}

func mkRouted(t *testing.T, first, second Link, defaults []string) *Report {
	t.Helper()
	now := time.Now()
	a := Sample{At: now, Links: []Link{first}}
	b := Sample{At: now.Add(2 * time.Second), Links: []Link{second}}
	r := &Report{Links: b.Links, Interval: 2 * time.Second, Deltas: Diff(a, b)}
	o := DefaultOptions()
	o.DefaultIfaces = defaults
	r.Analyze(o)
	return r
}

// up is a healthy gigabit link with n received packets.
func up(name string, rx uint64) Link {
	return Link{
		Name: name, OperState: "up", Carrier: true, AdminUp: true, MTU: 1500,
		Speed: 1000, SpeedKnown: true, Duplex: "full", DuplexKnown: true,
		Stats: Counters{RxPackets: rx, TxPackets: rx},
	}
}

func find(r *Report, kind string) (Finding, bool) {
	for _, f := range r.Findings {
		if f.Kind == kind {
			return f, true
		}
	}
	return Finding{}, false
}

func TestHealthyLinkProducesNoFindings(t *testing.T) {
	r := mk(t, up("eth0", 1_000_000), up("eth0", 1_100_000))
	if len(r.Findings) != 0 {
		t.Fatalf("healthy link produced findings: %+v", r.Findings)
	}
}

// The finding this package exists for.
func TestCRCErrorsAreCritical(t *testing.T) {
	a := up("eth0", 1_000_000)
	b := up("eth0", 1_010_000)
	b.Stats.RxCRCErrors = 500
	r := mk(t, a, b)

	f, ok := find(r, "wire-errors")
	if !ok {
		t.Fatalf("no wire-errors finding: %+v", r.Findings)
	}
	if f.Severity != Critical {
		t.Errorf("severity = %v, want Critical (500 errors in 10k frames)", f.Severity)
	}
	if !strings.Contains(f.Title, "CRC errors") {
		t.Errorf("title should name CRC specifically: %q", f.Title)
	}
	// The remedy has to start with the cheap test, not with the exotic one.
	if !strings.Contains(f.Remedy, "cable") {
		t.Errorf("remedy should start at the cable: %q", f.Remedy)
	}
}

// A couple of errors on a busy link is a marginal cable worth knowing about,
// not an outage. Calling it CRITICAL is how a tool gets uninstalled.
func TestFewCRCErrorsAreOnlyAWarning(t *testing.T) {
	a := up("eth0", 1_000_000)
	b := up("eth0", 2_000_000)
	b.Stats.RxCRCErrors = 3
	r := mk(t, a, b)

	f, ok := find(r, "wire-errors")
	if !ok {
		t.Fatal("3 CRC errors should still be reported")
	}
	if f.Severity != Warning {
		t.Errorf("severity = %v, want Warning: 3 errors in a million frames is marginal, not broken", f.Severity)
	}
}

// The whole point of sampling twice: a huge lifetime count that isn't moving is
// a cable someone already replaced, and must not fire.
func TestStaleLifetimeErrorsDoNotFire(t *testing.T) {
	a := up("eth0", 1_000_000)
	a.Stats.RxCRCErrors = 4_000_000
	b := up("eth0", 1_100_000)
	b.Stats.RxCRCErrors = 4_000_000 // not moving
	r := mk(t, a, b)

	if f, ok := find(r, "wire-errors"); ok {
		t.Errorf("a counter that stopped moving fired anyway: %q", f.Title)
	}
}

// A driver reload or counter wrap makes the second sample smaller than the
// first. Subtracting would synthesise billions of errors — the exact false
// CRITICAL this package must never produce.
func TestCounterResetDoesNotSynthesiseErrors(t *testing.T) {
	a := up("eth0", 5_000_000)
	a.Stats.RxCRCErrors = 900
	b := up("eth0", 12) // driver reloaded, counters back to ~0
	b.Stats.RxCRCErrors = 0
	r := mk(t, a, b)

	if f, ok := find(r, "wire-errors"); ok {
		t.Errorf("counter reset produced a wire-error finding: %q / %q", f.Title, f.Evidence)
	}
}

// Half-duplex alone is a choice; a late collision proves a mismatch.
func TestDuplexJudgement(t *testing.T) {
	t.Run("half duplex alone is a warning", func(t *testing.T) {
		a := up("eth0", 1000)
		a.Duplex, a.Speed = "half", 100
		b := up("eth0", 2000)
		b.Duplex, b.Speed = "half", 100
		r := mk(t, a, b)

		f, ok := find(r, "half-duplex")
		if !ok {
			t.Fatalf("no half-duplex finding: %+v", r.Findings)
		}
		if f.Severity != Warning {
			t.Errorf("severity = %v, want Warning without corroboration", f.Severity)
		}
		if _, mismatch := find(r, "duplex-mismatch"); mismatch {
			t.Error("claimed a mismatch with no late collisions to prove it")
		}
	})

	t.Run("late collisions are a mismatch, whatever duplex claims", func(t *testing.T) {
		a := up("eth0", 1000)
		b := up("eth0", 2000)
		b.Stats.TxWindow = 7 // late collisions, while duplex reports "full"
		r := mk(t, a, b)

		f, ok := find(r, "duplex-mismatch")
		if !ok {
			t.Fatalf("late collisions did not produce a mismatch finding: %+v", r.Findings)
		}
		if f.Severity != Critical {
			t.Errorf("severity = %v, want Critical", f.Severity)
		}
		if !strings.Contains(f.Detail, "slot time") {
			t.Errorf("detail should explain why a late collision is proof: %q", f.Detail)
		}
	})
}

// Wire errors and host drops share a symptom and have opposite fixes, so they
// must never be merged into one finding.
func TestHostDropsAreDistinctFromWireErrors(t *testing.T) {
	a := up("eth0", 1_000_000)
	b := up("eth0", 1_100_000)
	b.Stats.RxMissed = 400
	r := mk(t, a, b)

	f, ok := find(r, "host-drops")
	if !ok {
		t.Fatalf("no host-drops finding: %+v", r.Findings)
	}
	if _, wire := find(r, "wire-errors"); wire {
		t.Error("host drops were reported as a wire fault — that sends someone to change a good cable")
	}
	if !strings.Contains(f.Remedy, "ethtool -G") {
		t.Errorf("remedy should point at the ring buffer: %q", f.Remedy)
	}
	if !strings.Contains(f.Detail, "not a cabling fault") {
		t.Errorf("detail must say what this isn't: %q", f.Detail)
	}
}

func TestLinkFlapIsCritical(t *testing.T) {
	a := up("eth0", 1000)
	a.CarrierChanges = 4
	b := up("eth0", 1200)
	b.CarrierChanges = 8
	r := mk(t, a, b)

	f, ok := find(r, "link-flap")
	if !ok {
		t.Fatalf("no link-flap finding: %+v", r.Findings)
	}
	if f.Severity != Critical {
		t.Errorf("severity = %v, want Critical", f.Severity)
	}
	if !strings.Contains(f.Evidence, "+4") {
		t.Errorf("evidence should show the change, not the total: %q", f.Evidence)
	}
}

// A machine up for a year has legitimately accumulated carrier changes.
// Alarming on the lifetime total would fire on every long-lived host.
func TestOldCarrierChangesDoNotFire(t *testing.T) {
	a := up("eth0", 1000)
	a.CarrierChanges = 900
	b := up("eth0", 1200)
	b.CarrierChanges = 900
	r := mk(t, a, b)
	if _, ok := find(r, "link-flap"); ok {
		t.Error("a lifetime carrier-change count fired with no movement during the window")
	}
}

// The distinction that keeps a laptop's two spare NICs from burying a real fault.
func TestUnusedPortVersusLostLink(t *testing.T) {
	t.Run("never carried traffic is just an unused port", func(t *testing.T) {
		l := Link{Name: "eth1", AdminUp: true, Carrier: false, OperState: "down"}
		r := mk(t, l, l)
		f, ok := find(r, "unused-port")
		if !ok {
			t.Fatalf("expected unused-port: %+v", r.Findings)
		}
		if f.Severity != Info {
			t.Errorf("severity = %v, want Info", f.Severity)
		}
	})

	t.Run("the default route's link is never an unused port", func(t *testing.T) { // F152
		l := Link{Name: "eth0", AdminUp: true, Carrier: false, OperState: "down"}
		f, ok := find(mkRouted(t, l, l, []string{"eth0"}), "link-down")
		if !ok || f.Severity != Critical || strings.Contains(f.Title+f.Detail, "before") {
			t.Fatalf("got %+v", f)
		}
	})

	t.Run("the default route's link, lost, is critical", func(t *testing.T) {
		l := Link{Name: "eth0", AdminUp: true, Carrier: false, OperState: "down",
			Stats: Counters{RxPackets: 5_000_000}}
		r := mkRouted(t, l, l, []string{"eth0"})
		f, ok := find(r, "link-down")
		if !ok {
			t.Fatalf("expected link-down: %+v", r.Findings)
		}
		if f.Severity != Critical {
			t.Errorf("severity = %v, want Critical", f.Severity)
		}
	})

	t.Run("admin-down is nobody's problem", func(t *testing.T) {
		l := Link{Name: "eth2", AdminUp: false, Carrier: false, OperState: "down"}
		r := mk(t, l, l)
		if len(r.Findings) != 0 {
			t.Errorf("admin-down interface produced findings: %+v", r.Findings)
		}
	})
}

// Unknown speed and duplex are the normal reading for a wireless interface and
// a down port. Judging them would produce a finding on nearly every laptop.
func TestUnknownSpeedAndDuplexAreNeverJudged(t *testing.T) {
	l := Link{Name: "wlan0", AdminUp: true, Carrier: true, OperState: "up",
		Wireless: true, Stats: Counters{RxPackets: 100}}
	r := mk(t, l, l)
	if len(r.Findings) != 0 {
		t.Errorf("wireless interface with unknown speed/duplex produced findings: %+v", r.Findings)
	}
}

// A slow link is a note, never worse: narc cannot know what the port is
// supposed to run at, and 100 Mb/s is correct for much industrial equipment.
func TestSlowLinkIsOnlyANote(t *testing.T) {
	a := up("eth0", 1000)
	a.Speed = 100
	b := up("eth0", 2000)
	b.Speed = 100
	r := mk(t, a, b)

	f, ok := find(r, "link-speed")
	if !ok {
		t.Fatalf("expected a link-speed note: %+v", r.Findings)
	}
	if f.Severity != Info {
		t.Errorf("severity = %v, want Info — narc doesn't know the intended speed", f.Severity)
	}
	if !strings.Contains(f.Detail, "four pairs") {
		t.Errorf("detail should give the usual cause: %q", f.Detail)
	}
}

// Findings are printed in order, so the worst thing on the machine has to sort
// to the top regardless of interface name.
func TestFindingsSortWorstFirst(t *testing.T) {
	now := time.Now()
	a := Sample{At: now, Links: []Link{up("aaa0", 1000), up("zzz0", 1000)}}

	warn := up("aaa0", 2_000_000) // marginal: a warning
	warn.Stats.RxCRCErrors = 2
	crit := up("zzz0", 1100) // late collisions: critical
	crit.Stats.TxWindow = 3

	b := Sample{At: now.Add(2 * time.Second), Links: []Link{warn, crit}}
	r := &Report{Links: b.Links, Deltas: Diff(a, b)}
	r.Analyze(DefaultOptions())

	if len(r.Findings) < 2 {
		t.Fatalf("expected at least two findings, got %+v", r.Findings)
	}
	if r.Findings[0].Severity != Critical {
		t.Errorf("worst finding is not first: %+v", r.Findings)
	}
}

// An interface that appears or vanishes between samples has no meaningful
// delta, and inventing one would attribute a full lifetime counter to a
// two-second window.
func TestDiffIgnoresInterfacesPresentInOnlyOneSample(t *testing.T) {
	now := time.Now()
	a := Sample{At: now, Links: []Link{up("eth0", 10)}}
	b := Sample{At: now.Add(time.Second), Links: []Link{up("eth0", 20), up("eth1", 9_000_000)}}

	d := Diff(a, b)
	if len(d) != 1 || d[0].Name != "eth0" {
		t.Fatalf("expected only eth0, got %+v", d)
	}
}

func TestEveryFindingCarriesARemedy(t *testing.T) {
	a := up("eth0", 1000)
	b := up("eth0", 1100)
	b.Stats.RxCRCErrors = 50
	b.Stats.TxWindow = 2
	b.Stats.RxDropped = 9
	b.CarrierChanges = a.CarrierChanges + 1
	r := mk(t, a, b)

	if len(r.Findings) < 4 {
		t.Fatalf("expected several findings, got %d: %+v", len(r.Findings), r.Findings)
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

// F108: only what the host depends on is an outage, and only what has a cable
// gets "follow the cable".
func TestALostLinkIsJudgedByWhatDependsOnIt(t *testing.T) {
	for _, tc := range []struct {
		name     string
		link     Link
		defaults []string
		want     Severity
	}{
		{"way out", Link{Name: "eth0"}, []string{"eth0"}, Critical},
		{"no way out left", Link{Name: "eth0"}, []string{}, Critical},
		{"undocked, now on Wi-Fi", Link{Name: "eth0"}, []string{"wlan0"}, Warning},
		{"routes unknown", Link{Name: "eth0"}, nil, Warning},
		{"docker0 without containers", Link{Name: "docker0", virtual: true}, []string{"eth0"}, Info},
		{"docker0 on an offline host", Link{Name: "docker0", virtual: true}, []string{}, Info},
		{"a bridge that is the way out", Link{Name: "br0", virtual: true}, []string{"br0"}, Critical},
		{"Wi-Fi off, on a cable", Link{Name: "wlan0", Wireless: true}, []string{"eth0"}, Info},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.link.AdminUp, tc.link.Stats = true, Counters{RxPackets: 5000}
			f, ok := find(mkRouted(t, tc.link, tc.link, tc.defaults), "link-down")
			if !ok || f.Severity != tc.want {
				t.Errorf("got %v, want %v (%+v)", f.Severity, tc.want, f)
			}
			if (tc.link.virtual || tc.link.Wireless) && strings.Contains(f.Remedy, "cable") {
				t.Errorf("no cable to follow: %s", f.Remedy)
			}
		})
	}
}

func TestOneCarrierChangeIsNotAFlap(t *testing.T) {
	a, b := up("eth0", 1000), up("eth0", 1200)
	b.CarrierChanges = 1
	r := mk(t, a, b)
	if _, ok := find(r, "link-flap"); ok || len(r.Findings) != 1 || r.Findings[0].Severity != Info {
		t.Errorf("got %+v", r.Findings)
	}
}

// F122: rx_dropped also counts frames that nobody here listens for, so a switch
// that sends LLDP made a healthy host lose frames.
func TestUnclaimedFramesAreANote(t *testing.T) {
	for name, set := range map[string]func(*Counters){
		"dropped":    func(c *Counters) { c.RxDropped = 2 },
		"no handler": func(c *Counters) { c.RxNoHand = 2 },
	} {
		a, b := up("eth0", 1000), up("eth0", 1100)
		set(&b.Stats)
		r := mk(t, a, b)
		f, ok := find(r, "unclaimed-frames")
		if !ok || f.Severity != Info || !strings.Contains(f.Detail, "LLDP") || !strings.Contains(f.Remedy, "softnet_stat") {
			t.Errorf("%s: %+v", name, r.Findings)
		}
		if _, ring := find(r, "host-drops"); ring {
			t.Errorf("%s: called a full ring", name)
		}
	}
}
