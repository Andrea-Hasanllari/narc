package tui

import (
	"strings"
	"testing"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func appsReport(spotify int) *conns.Report {
	var socks []conns.Socket
	for i := 0; i < spotify; i++ {
		socks = append(socks, conns.Socket{Proto: "tcp", Process: "spotify", PID: 1329 + i%2*100, State: "ESTABLISHED",
			LocalAddr: "192.0.2.5", LocalPort: 40000 + i, RemoteAddr: "198.51.100.7", RemotePort: 443})
	}
	socks = append(socks, conns.Socket{Proto: "tcp", Process: "firefox", PID: 4242, State: "ESTABLISHED",
		LocalAddr: "192.0.2.5", LocalPort: 50000, RemoteAddr: "203.0.113.9", RemotePort: 443})
	return &conns.Report{Sockets: socks}
}

func TestAppsViewGroupsAndClimbs(t *testing.T) {
	m := NewConnsModel(nil, 0, 0)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	for n := 2; n <= 9; n++ { // spotify leaking a socket per refresh
		m.Update(connsReportMsg{report: appsReport(n)})
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("v")})
	v := ansi.Strip(m.View())
	if strings.Count(v, "spotify") != 1 {
		t.Errorf("spotify is not one row:\n%s", v)
	}
	if !strings.Contains(v, "1329,1429") || !strings.Contains(v, "▁▂▃▄▅▆▇█") {
		t.Errorf("pids or a climbing history missing:\n%s", v)
	}
	for _, sz := range sizes {
		m.Update(tea.WindowSizeMsg{Width: sz.w, Height: sz.h})
		assertFits(t, m.View(), sz.w, sz.h)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.byApp || m.filter != "spotify" {
		t.Errorf("enter did not open spotify's sockets: byApp=%v filter=%q", m.byApp, m.filter)
	}
}

func TestAppsHistoryForgetsClosedApps(t *testing.T) {
	m := NewConnsModel(nil, 0, 0)
	m.Update(connsReportMsg{report: appsReport(3)})
	only := &conns.Report{Sockets: appsReport(3).Sockets[:3]}
	for i := 0; i < 30; i++ {
		m.Update(connsReportMsg{report: only})
	}
	if _, ok := m.appHist["firefox"]; ok {
		t.Error("an app gone for 30 refreshes is still remembered")
	}
	if len(m.appHist["spotify"]) != 31 {
		t.Errorf("spotify history = %d samples, want 31", len(m.appHist["spotify"]))
	}
}

// A socket-level flag with no host-wide one is not "no red flags".
func TestFlagLineDoesNotContradictItself(t *testing.T) {
	m := NewConnsModel(nil, 0, 0)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	r := appsReport(2)
	r.Sockets[0].Flags = []string{"zero-window"}
	m.Update(connsReportMsg{report: r})
	v := ansi.Strip(m.View())
	if strings.Contains(v, "no red flags") || !strings.Contains(v, "1 socket flagged") {
		t.Errorf("flag line contradicts the table:\n%s", v)
	}
}
