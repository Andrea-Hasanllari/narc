package tui

import (
	"errors"
	tea "github.com/charmbracelet/bubbletea"
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/path"
	"github.com/charmbracelet/x/ansi"
)

// pathModel is a walk of three hops over n rounds, where hop 2 answers only
// every other probe — and the destination answers all of them, or none when
// destDown.
func pathModel(rounds int, destDown bool) *PathModel {
	m := NewPathModel()
	m.target, m.ip, m.editing, m.hops = "1.1.1.1", "1.1.1.1", false, map[int]*pathHop{}
	m.width, m.height = 120, 30
	m.started = time.Now()
	for i := 0; i < rounds; i++ {
		hops := []path.Hop{
			{TTL: 1, IP: "192.0.2.1", RTT: 2 * time.Millisecond},
			{TTL: 2, IP: "198.51.100.1", RTT: 6 * time.Millisecond, Silent: i%2 == 0},
			{TTL: 3, IP: "1.1.1.1", RTT: 14 * time.Millisecond, Dest: true, Silent: destDown},
		}
		mtu := path.MTU{Probed: true, Interface: 1500, Ceiling: 1500, Measured: 1500, Detail: "carries the full 1500-byte interface MTU"}
		m.absorb(&path.Report{Hops: hops, MTU: mtu}, i == 0)
	}
	return m
}

// mtr's most misread screen: an intermediate hop "losing" half its probes
// while the destination loses none. narc says what that means.
func TestPathCallsRateLimitingCosmetic(t *testing.T) {
	v := ansi.Strip(pathModel(10, false).View())
	if !strings.Contains(v, "loss at hop 2 does not carry through") {
		t.Errorf("cosmetic loss not explained:\n%s", v)
	}
	if !strings.Contains(v, "MTU carries the full 1500-byte") {
		t.Errorf("MTU verdict missing:\n%s", v)
	}
	assertFits(t, pathModel(10, false).View(), 120, 30)
	for _, sz := range sizes {
		m := pathModel(40, false)
		m.width, m.height = sz.w, sz.h
		assertFits(t, m.View(), sz.w, sz.h)
	}
}

func TestPathReportsRealLoss(t *testing.T) {
	v := ansi.Strip(pathModel(10, true).View())
	if !strings.Contains(v, "has not answered a single probe") {
		t.Errorf("loss at the destination not reported:\n%s", v)
	}
	if strings.Contains(v, "rate-limiting") {
		t.Errorf("real loss explained away as rate-limiting:\n%s", v)
	}
}

func TestPathReportsPartialLossAtTheEnd(t *testing.T) {
	m := pathModel(10, false)
	for i := 0; i < 10; i++ { // the destination now drops every other probe too
		m.absorb(&path.Report{Hops: []path.Hop{
			{TTL: 1, IP: "192.0.2.1", RTT: 2 * time.Millisecond},
			{TTL: 2, IP: "198.51.100.1", RTT: 6 * time.Millisecond},
			{TTL: 3, IP: "1.1.1.1", RTT: 14 * time.Millisecond, Dest: true, Silent: i%2 == 0},
		}}, false)
	}
	if v := ansi.Strip(m.View()); !strings.Contains(v, "probes to the destination are lost") {
		t.Errorf("partial loss at the destination not reported:\n%s", v)
	}
}

// tmux, and a terminal paste, deliver a whole typed target as one message.
func TestPathTargetTakesAPaste(t *testing.T) {
	m := NewPathModel()
	m.input = ""
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("example.com")})
	if m.input != "example.com" {
		t.Errorf("input = %q, want example.com", m.input)
	}
}

// TUI-10: a long IPv6 hop shows its name, not a name with half an address.
func TestHopCell(t *testing.T) {
	for _, tc := range []struct{ name, ip, want string }{
		{"router.lan", "192.168.1.254", "router.lan (192.168.1.254)"},
		{"mu-in-f100.1e100.net", "2a00:1450:4002:416::2004", "mu-in-f100.1e100.net"},
		{"", "2a00:1450:4002:416::2004", "2a00:1450:4002:416::2004"},
	} {
		if got := hopCell(tc.name, tc.ip, 34); got != tc.want {
			t.Errorf("hopCell(%q, %q) = %q, want %q", tc.name, tc.ip, got, tc.want)
		}
	}
}

// F124: the lookup ran inside Update, and the console stood still for up to 3 s.
func TestPathLooksTheNameUpOutsideUpdate(t *testing.T) {
	m := NewPathModel()
	m.width, m.height = 80, 24
	if m.Start("one.example") == nil || m.err != nil || m.ip != "" {
		t.Fatalf("Start did the lookup itself: ip %q, err %v", m.ip, m.err)
	}
	if v := ansi.Strip(m.View()); !strings.Contains(v, "looking the name up") {
		t.Errorf("nothing on the screen says what it waits for:\n%s", v)
	}
	first := m.gen
	m.Start("two.example")
	defer m.Close()
	m.Update(pathResolvedMsg{gen: first, ip: "192.0.2.1"})
	if m.ip != "" {
		t.Errorf("the first name's address is used for %s", m.target)
	}
	if _, walk := m.Update(pathResolvedMsg{gen: m.gen, ip: "192.0.2.2"}); walk == nil || m.ip != "192.0.2.2" {
		t.Error("the walk did not start")
	}
	m.Start("three.example")
	m.Update(pathResolvedMsg{gen: m.gen, err: errors.New("no such name")})
	if v := ansi.Strip(m.View()); m.running || !strings.Contains(v, "no such name") {
		t.Errorf("a failed lookup:\n%s", v)
	}
}

// F140: with `m` between two rounds, the tick already on its way started a
// second chain of rounds next to the first.
func TestMeasuringAgainDoesNotDoubleTheRounds(t *testing.T) {
	m := NewPathModel()
	m.Start("192.0.2.1")
	defer m.Close()
	m.Update(pathResolvedMsg{gen: m.gen, ip: "192.0.2.1"})
	done := pathRoundMsg{gen: m.gen, r: &path.Report{}}

	_, tick := m.Update(done)
	pending := tick() // sent, and not read yet
	if _, round := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("m")}); round == nil {
		t.Fatal("m did not start a round")
	}
	_, tick = m.Update(done) // it ends before the pending tick is read
	if _, round := m.Update(pending); round != nil {
		t.Error("the old tick starts a round of its own")
	}
	if _, round := m.Update(tick()); round == nil {
		t.Error("the rounds have stopped")
	}
}
