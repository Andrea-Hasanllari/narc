package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
)

// ⑯ caches the filtered+sorted socket list. A cache is only worth having if it
// is invalidated everywhere the answer can change, so these tests are about
// correctness first and the saved work second.

func report(socks ...conns.Socket) *conns.Report {
	return &conns.Report{Sockets: socks}
}

func flagged(port int, flags ...string) conns.Socket {
	return conns.Socket{Proto: "tcp", LocalAddr: "127.0.0.1", LocalPort: port,
		State: "CLOSE_WAIT", Flags: flags}
}

func stripped(port int) conns.Socket {
	return conns.Socket{Proto: "tcp", LocalAddr: "127.0.0.1", LocalPort: port,
		State: "ESTABLISHED"}
}

func TestVisibleSocketsCachesAndReturnsSameResult(t *testing.T) {
	m := NewConnsModel(nil, 0, 0)
	m.report = report(stripped(1), flagged(2, "close-wait-pileup"), stripped(3))

	first := m.visibleSockets()
	if !m.visibleValid {
		t.Fatal("cache not marked valid after the first call")
	}
	second := m.visibleSockets()
	if len(first) != 3 || len(second) != 3 {
		t.Fatalf("got %d then %d sockets, want 3 both times", len(first), len(second))
	}
	// Same backing array: the second call must not have rebuilt anything.
	if &first[0] != &second[0] {
		t.Error("second call rebuilt the list instead of returning the cache")
	}
}

func TestVisibleSocketsInvalidatedByNewReport(t *testing.T) {
	m := NewConnsModel(nil, 0, 0)
	m.report = report(stripped(1))
	if n := m.visibleCount(); n != 1 {
		t.Fatalf("visibleCount = %d, want 1", n)
	}

	// A refresh arriving through the real Update path must be reflected. This is
	// the invalidation that matters most: a stale cache here would freeze the
	// panel's contents while it kept claiming to be live.
	m.Update(connsReportMsg{report: report(stripped(1), stripped(2), stripped(3))})
	if n := m.visibleCount(); n != 3 {
		t.Errorf("visibleCount after a new report = %d, want 3 (stale cache)", n)
	}
}

func TestVisibleSocketsInvalidatedByFlaggedToggle(t *testing.T) {
	m := NewConnsModel(nil, 0, 0)
	m.report = report(stripped(1), flagged(2, "close-wait-pileup"), stripped(3))

	if n := m.visibleCount(); n != 3 {
		t.Fatalf("visibleCount = %d, want 3", n)
	}
	// Press `a` through the real key handler rather than setting the field.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	if n := m.visibleCount(); n != 1 {
		t.Errorf("visibleCount after `a` = %d, want 1 (stale cache)", n)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	if n := m.visibleCount(); n != 3 {
		t.Errorf("visibleCount after toggling back = %d, want 3", n)
	}
}

func TestSetFlaggedOnlyInvalidates(t *testing.T) {
	// SetFlaggedOnly is called before Init in the normal flow, but nothing
	// guarantees that forever, so it invalidates too.
	m := NewConnsModel(nil, 0, 0)
	m.report = report(stripped(1), flagged(2, "x"))
	_ = m.visibleSockets()
	m.SetFlaggedOnly(true)
	if n := m.visibleCount(); n != 1 {
		t.Errorf("visibleCount after SetFlaggedOnly = %d, want 1", n)
	}
}

func TestVisibleSocketsNoReport(t *testing.T) {
	m := NewConnsModel(nil, 0, 0)
	if got := m.visibleSockets(); got != nil {
		t.Errorf("visibleSockets with no report = %v, want nil", got)
	}
	if m.visibleValid {
		t.Error("cached a nil result; the first real report would not be shown")
	}
}

func TestVisibleSocketsEmptyResultIsCached(t *testing.T) {
	// An empty list is a legitimate answer, which is why validity is a separate
	// flag rather than a nil check on the slice.
	m := NewConnsModel(nil, 0, 0)
	m.report = report(stripped(1))
	m.SetFlaggedOnly(true)
	if n := m.visibleCount(); n != 0 {
		t.Fatalf("visibleCount = %d, want 0", n)
	}
	if !m.visibleValid {
		t.Error("empty result not cached; every keypress would recompute it")
	}
}

// TestKeypressDoesNotRebuild is the finding itself: scrolling used to filter,
// allocate and sort the whole table twice per keypress — once to bounds-check
// the cursor and once to draw.
func TestKeypressDoesNotRebuild(t *testing.T) {
	m := NewConnsModel(nil, 0, 0)
	m.report = report(stripped(1), stripped(2), stripped(3), stripped(4))
	before := m.visibleSockets()

	for i := 0; i < 3; i++ {
		m.Update(tea.KeyMsg{Type: tea.KeyDown})
	}
	after := m.visibleSockets()
	if &before[0] != &after[0] {
		t.Error("cursor movement rebuilt the visible list")
	}
	if m.cur.sel != 3 {
		t.Errorf("selected = %d, want 3", m.cur.sel)
	}
}
