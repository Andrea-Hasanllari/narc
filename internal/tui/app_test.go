package tui

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func testApp(w, h int) *App {
	a := NewApp(doctor.Options{}, 30*time.Second, nil, scan.DefaultOptions())
	a.Update(tea.WindowSizeMsg{Width: w, Height: h})
	r := &doctor.Report{Iface: "eth0", Subnet: "192.0.2.0/24",
		OK: []string{"gateway 192.0.2.1 reachable, 2ms", "2 DNS resolver(s) answering"}}
	a.Update(doctorReportMsg{r})
	return a
}

func keyMsg(s string) tea.KeyMsg {
	switch s {
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func TestAppFramesFit(t *testing.T) {
	for _, sz := range sizes {
		a := testApp(sz.w, sz.h)
		assertFits(t, a.View(), sz.w, sz.h)
		a.Update(keyMsg("3"))
		a.conns.Update(connsReportMsg{report: connsModel(40).report})
		assertFits(t, a.View(), sz.w, sz.h)
	}
}

// The home tab says what it checked and how to use it, even on a clean run.
func TestDoctorTabOnACleanHost(t *testing.T) {
	a := testApp(120, 36)
	v := ansi.Strip(a.View())
	for _, want := range []string{"1 Doctor", "nothing wrong found", "gateway 192.0.2.1 reachable", "leave this open"} {
		if !strings.Contains(v, want) {
			t.Errorf("home tab lacks %q:\n%s", want, v)
		}
	}
}

// The log is what catches an intermittent fault: a finding that appears and
// clears between two runs must leave both lines behind.
func TestDoctorTabLogsAppearAndClear(t *testing.T) {
	a := testApp(120, 36)
	f := doctor.NewFinding(doctor.Critical, "route", "gateway 192.0.2.1 is not answering", "check the cable")
	a.Update(doctorReportMsg{&doctor.Report{Findings: []doctor.Finding{f}}})
	a.Update(doctorReportMsg{&doctor.Report{}})
	v := ansi.Strip(a.View())
	if !regexp.MustCompile(`appeared +gateway 192.0.2.1 is not answering`).MatchString(v) ||
		!regexp.MustCompile(`cleared +gateway 192.0.2.1 is not answering`).MatchString(v) {
		t.Errorf("event log missing the fault:\n%s", v)
	}
}

// Keys belong to the app only when the panel is not taking text: in the
// conns filter, '1' and 'q' are characters.
func TestFilterKeepsTheAppKeys(t *testing.T) {
	a := testApp(120, 36)
	a.Update(keyMsg("3"))
	a.Update(keyMsg("/"))
	for _, k := range []string{"q", "1"} {
		_, cmd := a.Update(keyMsg(k))
		if cmd != nil {
			if _, quit := cmd().(tea.QuitMsg); quit {
				t.Fatal("q in the filter quit the app")
			}
		}
	}
	if a.active != tabConns {
		t.Errorf("'1' in the filter switched tabs to %d", a.active)
	}
	if a.conns.filter != "q1" {
		t.Errorf("filter = %q, want q1", a.conns.filter)
	}
}

func TestDropQuit(t *testing.T) {
	if dropQuit(tea.Quit) != nil {
		t.Error("a panel's tea.Quit got through")
	}
	tick := tea.Tick(time.Second, func(time.Time) tea.Msg { return nil })
	if dropQuit(tick) == nil {
		t.Error("an ordinary command was dropped")
	}
}

// Hosts is never swept at launch: only opening the tab sends packets.
func TestHostsSweepsOnlyWhenOpened(t *testing.T) {
	a := testApp(120, 36)
	a.doctor.report.Subnet = "127.0.0.1/32" // opening the tab really sweeps: keep it to loopback
	if a.hosts != nil {
		t.Fatal("the subnet was swept before anyone asked")
	}
	a.Update(keyMsg("tab"))
	if a.active != tabHosts || (a.hosts == nil && a.hostsErr == nil) {
		t.Errorf("opening Hosts did nothing: active=%d", a.active)
	}
	if a.hosts != nil {
		a.hosts.Close()
	}
}

// F49: ? on the Doctor and Path tabs shows the console's keys, any key goes
// back, and the tab strip says ? exists.
func TestConsoleHelp(t *testing.T) {
	a := testApp(120, 36)
	if !strings.Contains(ansi.Strip(a.View()), "? keys") {
		t.Error("the tab strip does not mention ?")
	}
	a.Update(keyMsg("?"))
	v := ansi.Strip(a.View())
	for _, want := range []string{"console · keys", "1 2 3 4", "re-run the checks", "measure the path MTU"} {
		if !strings.Contains(v, want) {
			t.Errorf("help is missing %q:\n%s", want, v)
		}
	}
	a.Update(keyMsg("x"))
	if a.help {
		t.Error("any key did not close the help")
	}
	if a.active != tabDoctor {
		t.Errorf("closing the help switched tabs to %d", a.active)
	}
}
