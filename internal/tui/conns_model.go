package tui

import (
	"context"
	"strconv"
	"strings"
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

	flaggedOnly  bool // show only anomalous sockets
	showTimeWait bool // list TIME_WAIT sockets instead of counting them
	inspecting   bool // show the selected socket's kernel detail under the table
	showHelp     bool
	filter       string
	filtering    bool
	sortBy       connSort

	cur cursor // selection + scroll over the visible socket list
	// selKey identifies the socket under the cursor by its addresses. The table
	// is re-read and re-sorted every interval; following an index meant the
	// highlighted row became a different connection every two seconds.
	selKey string
	// hiddenTW is how many TIME_WAIT sockets the current view is counting
	// rather than listing.
	hiddenTW int

	// visible caches the filtered+sorted socket list (⑯). Only a new report
	// and a change to what is shown (a toggle, the sort, the filter) can change
	// it, so it is rebuilt there and nowhere else. It used to be recomputed by every caller, and
	// visibleCount() is one of them, so a single ↓ keypress filtered, allocated
	// and sorted the whole socket table twice: once to bounds-check the cursor
	// and once to draw. nil means "not built yet", which is why the separate
	// validity flag exists: an empty result is a legitimate cached answer.
	visible      []conns.Socket
	visibleValid bool

	// The apps view (v): one row per program, with its socket count history.
	byApp   bool
	apps    []conns.App
	appHist map[string][]int
	appCur  cursor
	appSel  string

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
			m.noteApps(msg.report)
			m.invalidateVisible()
			m.reseek()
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

// connSort is what orders sockets after "flagged first", which always applies.
type connSort int

const (
	connSortProcess connSort = iota
	connSortState
	connSortRemote
	connSortRTT
	connSortCount
)

func (c connSort) String() string {
	switch c {
	case connSortState:
		return "state"
	case connSortRemote:
		return "remote"
	case connSortRTT:
		return "rtt"
	default:
		return "process"
	}
}

func (m *ConnsModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.filtering {
		switch msg.Type {
		case tea.KeyEnter:
			m.filtering = false
		case tea.KeyEsc:
			m.filtering, m.filter = false, ""
		case tea.KeyBackspace:
			if r := []rune(m.filter); len(r) > 0 {
				m.filter = string(r[:len(r)-1])
			}
		case tea.KeyRunes, tea.KeySpace:
			m.filter += string(msg.Runes)
		}
		m.invalidateVisible()
		m.reseek()
		return m, nil
	}

	key := msg.String()
	if m.showHelp {
		m.showHelp = false
		if key != "q" && key != "ctrl+c" {
			return m, nil
		}
	}

	if m.byApp && m.appsKey(key) {
		return m, nil
	}
	switch key {
	case "q", "ctrl+c":
		return m, tea.Quit
	case "?":
		m.showHelp = true
	case "v":
		m.byApp = !m.byApp
		m.inspecting = false
	case "a":
		m.flaggedOnly = !m.flaggedOnly
		m.invalidateVisible()
		m.reseek()
	case "t":
		m.showTimeWait = !m.showTimeWait
		m.invalidateVisible()
		m.reseek()
	case "s":
		m.sortBy = (m.sortBy + 1) % connSortCount
		m.invalidateVisible()
		m.reseek()
	case "/":
		m.filtering = true
	case "esc":
		switch {
		case m.inspecting:
			m.inspecting = false
		case m.filter != "":
			m.filter = ""
			m.invalidateVisible()
			m.reseek()
		}
	case "enter":
		m.inspecting = !m.inspecting
	case "p":
		m.paused = !m.paused
	case "r":
		if !m.collecting && !m.paused {
			m.collecting = true
			return m, m.collect()
		}
	default:
		socks := m.visibleSockets()
		if m.cur.key(key, len(socks), m.pageRows()) && len(socks) > 0 {
			m.selKey = sockKey(socks[m.cur.sel])
		}
	}
	return m, nil
}

// sockKey identifies a connection across refreshes.
func sockKey(s conns.Socket) string {
	return s.Proto + "|" + hostPortStr(s.LocalAddr, s.LocalPort) + "|" + hostPortStr(s.RemoteAddr, s.RemotePort)
}

// reseek puts the cursor back on the connection it was following, after a
// refresh or anything else that reorders the list.
func (m *ConnsModel) reseek() {
	socks := m.visibleSockets()
	at := -1
	if m.selKey != "" {
		for i, s := range socks {
			if sockKey(s) == m.selKey {
				at = i
				break
			}
		}
	}
	m.cur.seek(at, len(socks))
	if len(socks) > 0 {
		m.selKey = sockKey(socks[m.cur.sel])
	}
}

// selectedSocket returns the socket under the cursor, if there is one.
func (m *ConnsModel) selectedSocket() (conns.Socket, bool) {
	socks := m.visibleSockets()
	if len(socks) == 0 {
		return conns.Socket{}, false
	}
	m.cur.clamp(len(socks))
	return socks[m.cur.sel], true
}

// invalidateVisible drops the cached view. Call it from anywhere that changes
// what should be on screen.
func (m *ConnsModel) invalidateVisible() {
	m.visible, m.visibleValid = nil, false
}

// visibleSockets returns the sockets to display — filtered, with TIME_WAIT
// folded away unless asked for, and sorted so anomalies lead. Cached; see
// invalidateVisible.
//
// TIME_WAIT is counted rather than listed by default. Those sockets are closed
// connections waiting out a timer: they have no process, there is nothing to do
// about any single one, and on an ordinary machine they outnumber everything
// else — the panel used to open on a full screen of them. Their *count* is the
// signal (it is what the ephemeral-port flag watches), so that stays in the
// header, and any that are flagged are still listed.
func (m *ConnsModel) visibleSockets() []conns.Socket {
	if m.visibleValid {
		return m.visible
	}
	if m.report == nil {
		return nil // not cached: the next report is what makes this meaningful
	}
	src := m.report.Sockets
	out := make([]conns.Socket, 0, len(src))
	f := strings.ToLower(m.filter)
	m.hiddenTW = 0
	for _, s := range src {
		if m.flaggedOnly && len(s.Flags) == 0 {
			continue
		}
		if f != "" && !strings.Contains(sockHaystack(s), f) {
			continue
		}
		if s.State == "TIME_WAIT" && !m.showTimeWait && len(s.Flags) == 0 && f == "" {
			m.hiddenTW++
			continue
		}
		out = append(out, s)
	}
	sortSocketsBy(out, m.sortBy)
	m.visible, m.visibleValid = out, true
	return out
}

// sockHaystack is everything on a socket's row, lower-cased, for the filter.
func sockHaystack(s conns.Socket) string {
	return strings.ToLower(strings.Join([]string{
		s.Proto, hostPortStr(s.LocalAddr, s.LocalPort), hostPortStr(s.RemoteAddr, s.RemotePort),
		s.State, s.Process, strconv.Itoa(s.PID), s.Unit, strings.Join(s.Flags, " "),
	}, " "))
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

// Capturing reports whether the panel is taking typed text (the filter).
func (m *ConnsModel) Capturing() bool { return m.filtering }

// SelectedTarget is the far end of the socket under the cursor, for `why`.
// A listening socket has no far end, and ok is false.
func (m *ConnsModel) SelectedTarget() (host string, port int, ok bool) {
	if m.byApp {
		return "", 0, false
	}
	s, found := m.selectedSocket()
	if !found || s.RemoteAddr == "" || s.RemotePort == 0 {
		return "", 0, false
	}
	return s.RemoteAddr, s.RemotePort, true
}
