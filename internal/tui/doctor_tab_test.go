package tui

import (
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// F54: the LIVE panel's DNS row was the router again, over IPv6, tracking the
// GATEWAY row sample for sample. Only the router itself may be labelled as
// such — a Pi-hole beside it and a resolver beyond it must not be.
func TestSameBox(t *testing.T) {
	const gw, gwMAC = "192.0.2.1", "02:00:00:00:00:01"
	macs := map[string]string{
		gw:             gwMAC,
		"fe80::1":      gwMAC, // the router's link-local: IPv6's first hop
		"192.0.2.53":   "02:00:00:00:00:53",
		"2001:db8::53": "02:00:00:00:00:53",
		"2001:db8::1":  gwMAC,
	}
	cases := []struct {
		name     string
		res      string
		macs     map[string]string
		firstHop bool
		want     bool
	}{
		{"the router's ULA, off-link, answers at hop 1", "fd00:ee::1", macs, true, true},
		{"the router's own on-link IPv6 address", "2001:db8::1", macs, false, true},
		{"a Pi-hole on the LAN (IPv4)", "192.0.2.53", macs, true, false},
		{"a Pi-hole on the LAN (IPv6)", "2001:db8::53", macs, true, false},
		{"a public resolver beyond the router", "8.8.8.8", macs, false, false},
		{"an IPv6 resolver beyond the router", "2001:4860:4860::8888", macs, false, false},
		{"gateway MAC unknown", "fd00:ee::1", map[string]string{"fe80::1": gwMAC}, true, false},
		{"off-link IPv6 but no IPv6 neighbour is the router", "fd00:ee::1",
			map[string]string{gw: gwMAC, "fe80::9": "02:00:00:00:00:09"}, true, false},
	}
	for _, tc := range cases {
		if got := sameBox(gw, tc.res, tc.macs, tc.firstHop); got != tc.want {
			t.Errorf("%s: sameBox = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// F76: every report scheduled the next run, so each press of r left one more
// loop behind it, and the checks ran twice, then three times, per interval.
func TestRunNowDoesNotAddALoop(t *testing.T) {
	m := NewDoctorModel(doctor.Options{}, time.Hour, scan.DefaultOptions())
	m.Update(doctorReportMsg{&doctor.Report{}})
	first := m.nextTick()
	m.Update(keyMsg("r"))
	m.Update(doctorReportMsg{&doctor.Report{}})

	if _, cmd := m.Update(first); cmd != nil || m.running {
		t.Error("the loop from before r is still going round")
	}
	if _, cmd := m.Update(m.nextTick()); cmd == nil || !m.running {
		t.Error("the loop after r stopped")
	}
}

// F73: the finding stays on screen, the login is not repeated until r.
func TestRefusedLoginIsRepeatedNotRetried(t *testing.T) {
	refused := doctor.NewFinding(doctor.Critical, "database", "refused the credentials", "check them")
	m := NewDoctorModel(doctor.Options{DSN: "postgres://u:p@192.0.2.7/x"}, time.Hour, scan.DefaultOptions())
	m.Update(doctorReportMsg{&doctor.Report{Findings: []doctor.Finding{refused}, LoginRefused: &refused}})
	m.Update(m.nextTick())
	if m.opts.LoginRefused == nil {
		t.Fatal("the next automatic run would log in again")
	}
	m.Update(doctorReportMsg{&doctor.Report{Findings: []doctor.Finding{refused}, LoginRefused: &refused}})
	m.Update(keyMsg("r"))
	if m.opts.LoginRefused != nil {
		t.Error("r did not ask for a new login")
	}
}
