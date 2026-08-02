package tui

import (
	"context"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
)

// ---- messages -------------------------------------------------------------

type connsReportMsg struct {
	report *conns.Report
	err    error
}
type connsTickMsg time.Time

// ---- model ----------------------------------------------------------------

// ConnsModel is the live socket-inspector panel: it re-reads the host's
// connection table on an interval and renders it with anomalies highlighted.
// Read-only — it never kills a socket, it only surfaces the bad ones.
type ConnsModel struct {
	coll     conns.Collector
	interval time.Duration
	timeout  time.Duration

	report     *conns.Report
	err        error
	lastUpdate time.Time
	collecting bool
	paused     bool

	flaggedOnly bool // show only anomalous sockets
	selected    int  // index into the visible socket list

	// visible caches the filtered+sorted socket list (⑯). Only two things can
	// change it — a new report and the flagged-only toggle — so it is rebuilt
	// there and nowhere else. It used to be recomputed by every caller, and
	// visibleCount() is one of them, so a single ↓ keypress filtered, allocated
	// and sorted the whole socket table twice: once to bounds-check the cursor
	// and once to draw. nil means "not built yet", which is why the separate
	// validity flag exists: an empty result is a legitimate cached answer.
	visible      []conns.Socket
	visibleValid bool

	width, height int
}

// NewConnsModel builds a live panel around an already-open collector. The
// caller retains ownership of the collector and closes it.
func NewConnsModel(coll conns.Collector, interval, timeout time.Duration) *ConnsModel {
	return &ConnsModel{
		coll:     coll,
		interval: interval,
		timeout:  timeout,
	}
}

// SetFlaggedOnly seeds the flagged-only view, so `conns --watch --flagged`
// opens where the user asked instead of dropping the flag on the floor (⑩).
// The `a` key still toggles it.
func (m *ConnsModel) SetFlaggedOnly(v bool) { m.flaggedOnly = v; m.invalidateVisible() }

func (m *ConnsModel) Init() tea.Cmd {
	m.collecting = true
	return m.collect()
}

// collect runs one read-only Collect off the UI thread with its own timeout.
// Collects never overlap: the loop only issues a new one after the previous
// message lands.
func (m *ConnsModel) collect() tea.Cmd {
	coll, timeout := m.coll, m.timeout
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		r, err := coll.Collect(ctx)
		return connsReportMsg{report: r, err: err}
	}
}

func connsTick(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(t time.Time) tea.Msg { return connsTickMsg(t) })
}

func (m *ConnsModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case connsReportMsg:
		m.collecting = false
		m.lastUpdate = time.Now()
		if msg.err != nil {
			m.err = msg.err
		} else {
			m.err = nil
			m.report = msg.report
			m.invalidateVisible()
			m.clampSelection()
		}
		return m, connsTick(m.interval)

	case connsTickMsg:
		if m.paused || m.collecting {
			return m, connsTick(m.interval)
		}
		m.collecting = true
		return m, m.collect()

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m *ConnsModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "ctrl+c":
		return m, tea.Quit
	case "a":
		m.flaggedOnly = !m.flaggedOnly
		m.invalidateVisible()
		m.selected = 0
	case "p":
		m.paused = !m.paused
	case "r":
		if !m.collecting && !m.paused {
			m.collecting = true
			return m, m.collect()
		}
	case "up", "k":
		if m.selected > 0 {
			m.selected--
		}
	case "down", "j":
		if m.selected < m.visibleCount()-1 {
			m.selected++
		}
	}
	return m, nil
}

// invalidateVisible drops the cached view. Call it from anywhere that changes
// what should be on screen — currently a new report and the `a` toggle.
func (m *ConnsModel) invalidateVisible() {
	m.visible, m.visibleValid = nil, false
}

// visibleSockets returns the sockets to display, sorted so anomalies bubble to
// the top, honoring the flagged-only toggle. Cached; see invalidateVisible.
func (m *ConnsModel) visibleSockets() []conns.Socket {
	if m.visibleValid {
		return m.visible
	}
	if m.report == nil {
		return nil // not cached: the next report is what makes this meaningful
	}
	src := m.report.Sockets
	out := make([]conns.Socket, 0, len(src))
	for _, s := range src {
		if m.flaggedOnly && len(s.Flags) == 0 {
			continue
		}
		out = append(out, s)
	}
	sortSockets(out)
	m.visible, m.visibleValid = out, true
	return out
}

func (m *ConnsModel) visibleCount() int { return len(m.visibleSockets()) }

// flaggedCount is how many sockets carry an anomaly flag this cycle.
func (m *ConnsModel) flaggedCount() int {
	if m.report == nil {
		return 0
	}
	n := 0
	for _, s := range m.report.Sockets {
		if len(s.Flags) > 0 {
			n++
		}
	}
	return n
}

func (m *ConnsModel) clampSelection() {
	if n := m.visibleCount(); m.selected >= n {
		m.selected = n - 1
	}
	if m.selected < 0 {
		m.selected = 0
	}
}
