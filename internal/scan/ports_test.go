package scan

import "testing"

// The safety gate, expressed as a test rather than as a comment somebody can
// edit past. Industrial ports must never enter the default probe set: some PLCs
// and field devices have small connection tables and a few fault or drop live
// sessions on an unexpected connection, so touching them has to stay an
// explicit per-run choice (`--ports ot`). `narc doctor` uses DefaultPorts, and
// doctor runs with no arguments — if an OT port ever lands here, narc starts
// connecting to plant equipment on a command whose entire promise is that it is
// safe to run blind.
func TestDefaultPortsContainNoIndustrialPorts(t *testing.T) {
	ot := map[int]bool{}
	for _, p := range OTPorts {
		ot[p] = true
	}
	for _, p := range DefaultPorts {
		if ot[p] {
			t.Errorf("port %d is in both DefaultPorts and OTPorts — the default sweep "+
				"would now touch industrial equipment, including from `narc doctor`", p)
		}
	}
}

func TestPortSet(t *testing.T) {
	if got, ok := PortSet("default"); !ok || len(got) != len(DefaultPorts) {
		t.Errorf("default set = %v, ok=%v", got, ok)
	}
	if got, ok := PortSet("ot"); !ok || len(got) != len(OTPorts) {
		t.Errorf("ot set = %v, ok=%v", got, ok)
	}
	if got, ok := PortSet("industrial"); !ok || len(got) != len(OTPorts) {
		t.Errorf("industrial should alias ot: %v, ok=%v", got, ok)
	}
	if got, ok := PortSet("all"); !ok || len(got) != len(DefaultPorts)+len(OTPorts) {
		t.Errorf("all set = %v, ok=%v", got, ok)
	}
	if _, ok := PortSet("nonsense"); ok {
		t.Error("an unknown set name was accepted")
	}
}

// The returned slice must not alias the package's own, or a caller appending to
// it would silently rewrite the default probe set for the rest of the process.
func TestPortSetReturnsACopy(t *testing.T) {
	got, _ := PortSet("default")
	if len(got) == 0 {
		t.Fatal("empty default set")
	}
	orig := DefaultPorts[0]
	got[0] = 65000
	if DefaultPorts[0] != orig {
		t.Fatal("PortSet handed out a slice aliasing DefaultPorts")
	}
}

// The ports narc claims are industrial should be the ones it can also name.
// A port probed but rendered as a bare number teaches an operator nothing.
func TestOTPortsAreAllNameable(t *testing.T) {
	// hostdetail owns the name table; this asserts the sets don't drift apart
	// by checking the numbers here are the well-known industrial ones.
	want := map[int]string{
		102: "S7comm", 502: "Modbus/TCP", 1911: "Niagara Fox", 2222: "EtherNet/IP",
		4840: "OPC UA", 5007: "MELSEC", 9600: "FINS", 20000: "DNP3",
		44818: "EtherNet/IP", 47808: "BACnet",
	}
	for _, p := range OTPorts {
		if _, ok := want[p]; !ok {
			t.Errorf("OTPorts contains %d, which this test doesn't recognise — "+
				"if it's a real industrial port, add it to hostdetail's wellKnown too", p)
		}
	}
}
