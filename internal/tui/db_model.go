package tui

import (
	"context"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Andrea-Hasanllari/narc/internal/db"
)

// ---- messages -------------------------------------------------------------

type dbReportMsg struct {
	report *db.Report
	err    error
}
type dbTickMsg time.Time

// ---- model ----------------------------------------------------------------

// DBModel is the live database-health panel: it re-runs a read-only collector
// on an interval and renders the latest Report with anomalies highlighted.
type DBModel struct {
	engine   db.Engine
	coll     db.Collector
	interval time.Duration
	timeout  time.Duration

	report     *db.Report
	err        error
	lastUpdate time.Time
	collecting bool
	paused     bool

	showAll  bool // show every session, not just flagged ones
	selected int  // index into the visible session list

	width, height int
}

// NewDBModel builds a live panel around an already-open collector. The model
// takes ownership of nothing — the caller still closes the collector.
func NewDBModel(engine db.Engine, coll db.Collector, interval, timeout time.Duration) *DBModel {
	return &DBModel{
		engine:   engine,
		coll:     coll,
		interval: interval,
		timeout:  timeout,
	}
}

// SetShowAll seeds the show-every-session view, so `db --watch --all` opens
// where the user asked instead of dropping the flag on the floor (⑩). The `a`
// key still toggles it.
func (m *DBModel) SetShowAll(v bool) { m.showAll = v }

func (m *DBModel) Init() tea.Cmd {
	m.collecting = true
	return m.collect()
}

// collect runs one read-only Collect off the UI thread with its own timeout.
// Collects never overlap: the loop only issues a new one after the previous
// dbReportMsg lands, which keeps the single pooled connection honest.
func (m *DBModel) collect() tea.Cmd {
	coll, timeout := m.coll, m.timeout
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		r, err := coll.Collect(ctx)
		return dbReportMsg{report: r, err: err}
	}
}

func dbTick(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(t time.Time) tea.Msg { return dbTickMsg(t) })
}

func (m *DBModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case dbReportMsg:
		m.collecting = false
		m.lastUpdate = time.Now()
		if msg.err != nil {
			m.err = msg.err
		} else {
			m.err = nil
			m.report = msg.report
			m.clampSelection()
		}
		// Wait out the interval, then collect again.
		return m, dbTick(m.interval)

	case dbTickMsg:
		if m.paused || m.collecting {
			return m, dbTick(m.interval) // keep ticking so unpause/idle resumes cleanly
		}
		m.collecting = true
		return m, m.collect()

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m *DBModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "ctrl+c":
		return m, tea.Quit
	case "a":
		m.showAll = !m.showAll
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
		if m.selected < m.visibleSessionCount()-1 {
			m.selected++
		}
	}
	return m, nil
}

// visibleSessions returns the sessions to display given the all/flagged toggle.
func (m *DBModel) visibleSessions() []db.Session {
	if m.report == nil {
		return nil
	}
	if m.showAll {
		return m.report.Sessions
	}
	out := make([]db.Session, 0, len(m.report.Sessions))
	for _, s := range m.report.Sessions {
		if len(s.Flags) > 0 {
			out = append(out, s)
		}
	}
	return out
}

func (m *DBModel) visibleSessionCount() int { return len(m.visibleSessions()) }

func (m *DBModel) clampSelection() {
	if n := m.visibleSessionCount(); m.selected >= n {
		m.selected = n - 1
	}
	if m.selected < 0 {
		m.selected = 0
	}
}
