//go:build linux

package nic

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// fakeIface writes a sysfs-shaped interface directory. This is how the faults
// that cannot be produced in software get tested through the *real* reader
// rather than only through the judgement: no amount of veth staging will make a
// kernel report a CRC error or a late collision, because both require damaged
// electrical signalling on a physical wire.
type fakeIface struct {
	name     string
	typ      int
	flags    string // hex, as sysfs writes it
	carrier  string // "0" / "1" / "" to omit the file entirely
	changes  int
	speed    string // "-1" and "" both mean unknown
	duplex   string
	wireless bool
	virtual  bool // no device behind it
	stats    map[string]uint64
}

func writeTree(t *testing.T, ifaces ...fakeIface) string {
	t.Helper()
	root := t.TempDir()
	for _, f := range ifaces {
		dir := filepath.Join(root, f.name)
		if err := os.MkdirAll(filepath.Join(dir, "statistics"), 0o755); err != nil {
			t.Fatal(err)
		}
		w := func(name, val string) {
			if val == "" {
				return
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(val+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		w("type", strconv.Itoa(f.typ))
		w("flags", f.flags)
		w("carrier", f.carrier)
		w("carrier_changes", strconv.Itoa(f.changes))
		w("speed", f.speed)
		w("duplex", f.duplex)
		w("mtu", "1500")
		w("operstate", "up")
		w("address", "aa:bb:cc:dd:ee:ff")
		if !f.virtual {
			if err := os.MkdirAll(filepath.Join(dir, "device"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if f.wireless {
			if err := os.MkdirAll(filepath.Join(dir, "wireless"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for k, v := range f.stats {
			if err := os.WriteFile(filepath.Join(dir, "statistics", k),
				[]byte(strconv.FormatUint(v, 10)+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func TestCollectReadsSysfsShape(t *testing.T) {
	root := writeTree(t, fakeIface{
		name: "eth0", typ: arphrdEther, flags: "0x1003", carrier: "1", changes: 7,
		speed: "1000", duplex: "full",
		stats: map[string]uint64{"rx_packets": 42, "rx_crc_errors": 3, "tx_window_errors": 1},
	})

	s, err := Collect(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Links) != 1 {
		t.Fatalf("got %d links, want 1", len(s.Links))
	}
	l := s.Links[0]
	if l.Name != "eth0" || !l.Carrier || !l.AdminUp {
		t.Errorf("link = %+v", l)
	}
	if l.CarrierChanges != 7 {
		t.Errorf("carrier_changes = %d, want 7", l.CarrierChanges)
	}
	if !l.SpeedKnown || l.Speed != 1000 {
		t.Errorf("speed = %d known=%v", l.Speed, l.SpeedKnown)
	}
	if !l.DuplexKnown || l.Duplex != "full" {
		t.Errorf("duplex = %q known=%v", l.Duplex, l.DuplexKnown)
	}
	if l.Stats.RxCRCErrors != 3 || l.Stats.TxWindow != 1 || l.Stats.RxPackets != 42 {
		t.Errorf("counters = %+v", l.Stats)
	}
	// Counters the driver doesn't export must read as zero, not as an error:
	// drivers genuinely differ in which files they publish.
	if l.Stats.RxFIFO != 0 {
		t.Errorf("absent counter should be 0, got %d", l.Stats.RxFIFO)
	}
}

// The two readings that are routine on real hardware and must never become
// findings: a down Ethernet port answers speed "-1", and a wireless interface
// has no speed or duplex file at all.
func TestUnknownSpeedAndDuplexAreNotKnown(t *testing.T) {
	root := writeTree(t,
		fakeIface{name: "eth0", typ: arphrdEther, flags: "0x1002", carrier: "0",
			speed: "-1", duplex: "unknown"},
		fakeIface{name: "wlan0", typ: arphrdEther, flags: "0x1003", carrier: "1",
			wireless: true},
	)
	s, err := Collect(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range s.Links {
		if l.SpeedKnown {
			t.Errorf("%s: speed reported as known (%d)", l.Name, l.Speed)
		}
		if l.DuplexKnown {
			t.Errorf("%s: duplex reported as known (%q)", l.Name, l.Duplex)
		}
	}
	for _, l := range s.Links {
		if l.Name == "wlan0" && !l.Wireless {
			t.Error("wlan0 not detected as wireless")
		}
	}
}

// Loopback has no physical layer to have a fault in, so it is skipped unless
// asked for. Otherwise every host would carry a permanent irrelevant row.
func TestLoopbackSkippedUnlessAll(t *testing.T) {
	root := writeTree(t,
		fakeIface{name: "lo", typ: arphrdLoopback, flags: "0x9", carrier: "1"},
		fakeIface{name: "eth0", typ: arphrdEther, flags: "0x1003", carrier: "1"},
	)
	s, _ := Collect(Options{Root: root})
	if len(s.Links) != 1 || s.Links[0].Name != "eth0" {
		t.Fatalf("default collect returned %+v, want only eth0", names(s))
	}
	all, _ := Collect(Options{Root: root, All: true})
	if len(all.Links) != 2 {
		t.Fatalf("--all returned %v, want both", names(all))
	}
}

func names(s Sample) []string {
	var out []string
	for _, l := range s.Links {
		out = append(out, l.Name)
	}
	return out
}

// End-to-end through the real reader: a cable failing badly enough to be
// CRITICAL, plus the late collision that proves a duplex mismatch. Neither can
// be produced by any amount of veth staging, so this is the only way to
// exercise the path from sysfs bytes to remedy.
func TestRunDetectsWireFaultsThroughTheReader(t *testing.T) {
	before := map[string]uint64{"rx_packets": 1_000_000, "rx_crc_errors": 10, "tx_window_errors": 0}
	root := writeTree(t, fakeIface{
		name: "eth0", typ: arphrdEther, flags: "0x1003", carrier: "1",
		speed: "1000", duplex: "full", stats: before,
	})

	first, err := Collect(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}

	// The cable degrades: 800 CRC errors and 4 late collisions in 10k frames.
	after := map[string]uint64{"rx_packets": 1_010_000, "rx_crc_errors": 810, "tx_window_errors": 4}
	for k, v := range after {
		if err := os.WriteFile(filepath.Join(root, "eth0", "statistics", k),
			[]byte(strconv.FormatUint(v, 10)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	second, err := Collect(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	second.At = first.At.Add(2 * time.Second)

	r := &Report{Links: second.Links, Deltas: Diff(first, second), Interval: 2 * time.Second}
	r.Analyze(DefaultOptions())

	wire, ok := find(r, "wire-errors")
	if !ok {
		t.Fatalf("no wire-errors finding: %+v", r.Findings)
	}
	if wire.Severity != Critical {
		t.Errorf("wire severity = %v, want Critical", wire.Severity)
	}
	// The delta is 800, not the lifetime 810 — the whole point of sampling.
	if !contains(wire.Evidence, "crc=800") {
		t.Errorf("evidence should report the delta, not the total: %q", wire.Evidence)
	}
	dup, ok := find(r, "duplex-mismatch")
	if !ok {
		t.Fatalf("no duplex-mismatch finding: %+v", r.Findings)
	}
	if dup.Severity != Critical {
		t.Errorf("duplex severity = %v, want Critical", dup.Severity)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

// A cancelled context during the sampling wait must hand back the single sample
// it already has, saying what didn't run — not exit with nothing, which is ⑰'s
// mistake in a different command.
func TestRunInterruptedKeepsTheFirstSample(t *testing.T) {
	root := writeTree(t, fakeIface{
		name: "eth0", typ: arphrdEther, flags: "0x1003", carrier: "1",
		stats: map[string]uint64{"rx_packets": 5},
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	r, err := Run(ctx, Options{Root: root, Interval: time.Hour})
	if err != nil {
		t.Fatalf("interrupted run returned an error instead of a partial report: %v", err)
	}
	if len(r.Links) != 1 {
		t.Errorf("lost the first sample: %+v", r.Links)
	}
	if len(r.Skipped) == 0 {
		t.Error("interrupted run did not say which checks were skipped")
	}
	if len(r.Deltas) != 0 {
		t.Errorf("produced deltas from a single sample: %+v", r.Deltas)
	}
}
