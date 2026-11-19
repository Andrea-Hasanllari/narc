package tui

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	tea "github.com/charmbracelet/bubbletea"
)

// DoctorModel is the app's home tab: `narc doctor`, re-run on a timer, with a
// log of what changed between runs.
//
// The log is the point. The faults people describe as "intermittent" — a
// flapping link, a gateway that drops out for ten seconds, a socket pile-up
// that clears itself — are exactly the ones a one-shot run misses, because by
// the time someone types the command the fault has gone. Left open, this tab
// catches the moment a finding appears, and keeps the line after it clears.
type DoctorModel struct {
	opts     doctor.Options
	interval time.Duration

	report  *doctor.Report
	running bool
	runs    int
	last    time.Time
	events  []doctorEvent
	active  map[string]doctor.Finding // findings in the latest run, by title

	width, height int
}

type doctorEvent struct {
	at      time.Time
	cleared bool
	f       doctor.Finding
}

type doctorReportMsg struct{ r *doctor.Report }
type doctorTickMsg time.Time

// maxEvents bounds the log; it is a view, not a record (that is `baseline`).
const maxEvents = 200

func NewDoctorModel(opts doctor.Options, interval time.Duration) *DoctorModel {
	return &DoctorModel{opts: opts, interval: interval, active: map[string]doctor.Finding{}}
}

func (m *DoctorModel) Init() tea.Cmd {
	m.running = true
	return m.run()
}

func (m *DoctorModel) run() tea.Cmd {
	opts := m.opts
	return func() tea.Msg {
		return doctorReportMsg{doctor.Run(context.Background(), opts)}
	}
}

// Report is the latest run, or nil before the first one lands. The app reads
// it for the title bar: interface, subnet and overall state.
func (m *DoctorModel) Report() *doctor.Report { return m.report }

func (m *DoctorModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case doctorReportMsg:
		m.running = false
		m.runs++
		m.last = time.Now()
		m.diff(msg.r)
		m.report = msg.r
		return m, tea.Tick(m.interval, func(t time.Time) tea.Msg { return doctorTickMsg(t) })
	case doctorTickMsg:
		if !m.running {
			m.running = true
			return m, m.run()
		}
	case tea.KeyMsg:
		if msg.String() == "r" && !m.running {
			m.running = true
			return m, m.run()
		}
	}
	return m, nil
}

// diff logs every finding that appeared or cleared since the previous run.
// The first run is a baseline, not a change, so it logs nothing.
func (m *DoctorModel) diff(r *doctor.Report) {
	now := map[string]doctor.Finding{}
	for _, f := range r.Findings {
		now[f.Title] = f
	}
	if m.runs > 1 {
		t := time.Now()
		for title, f := range now {
			if _, ok := m.active[title]; !ok {
				m.events = append(m.events, doctorEvent{at: t, f: f})
			}
		}
		for title, f := range m.active {
			if _, ok := now[title]; !ok {
				m.events = append(m.events, doctorEvent{at: t, cleared: true, f: f})
			}
		}
		if len(m.events) > maxEvents {
			m.events = m.events[len(m.events)-maxEvents:]
		}
	}
	m.active = now
}

func (m *DoctorModel) View() string { return clampFrame(m.render(), m.width, m.height) }

func (m *DoctorModel) render() string {
	var b strings.Builder
	if m.report == nil {
		b.WriteString(cDim.Render("  running doctor — link, gateway, DNS, sockets, conflicts, TLS…"))
		return b.String()
	}
	r := m.report

	// Verdict line.
	crit, warn := 0, 0
	for _, f := range r.Findings {
		switch f.Severity {
		case doctor.Critical:
			crit++
		case doctor.Warning:
			warn++
		}
	}
	switch {
	case crit > 0:
		b.WriteString(cRed.Bold(true).Render(fmt.Sprintf("  ✗ %d critical", crit)))
		if warn > 0 {
			b.WriteString(cYellow.Render(fmt.Sprintf("  ·  %d warning", warn)))
		}
	case warn > 0:
		b.WriteString(cYellow.Bold(true).Render(fmt.Sprintf("  ⚠ %d warning", warn)))
	default:
		b.WriteString(cGreen.Bold(true).Render("  ✓ nothing wrong found"))
	}
	status := fmt.Sprintf("checked %s ago · every %s", time.Since(m.last).Truncate(time.Second), m.interval)
	if m.running {
		status = "checking…"
	}
	b.WriteString(cDim.Render("   " + status))
	b.WriteString("\n\n")

	w := m.width - 4
	if w < 20 {
		w = 20
	}

	// Findings, worst first, each with its fix.
	fs := append([]doctor.Finding(nil), r.Findings...)
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Severity > fs[j].Severity })
	for _, f := range fs {
		mark, st := cYellow.Render("⚠"), cYellow
		if f.Severity == doctor.Critical {
			mark, st = cRed.Render("✗"), cRed
		}
		b.WriteString("  " + mark + " " + st.Render(pad(f.Title, w-2)) + "\n")
		for _, line := range wrapText(f.Remedy, w-4) {
			b.WriteString("      " + cCyan.Render(line) + "\n")
		}
	}
	if len(fs) > 0 {
		b.WriteString("\n")
	}

	// What passed: the reassurance on an incident call.
	b.WriteString(cHead.Render("  CHECKED") + "\n")
	for _, ok := range r.OK {
		b.WriteString("  " + cGreen.Render("✓") + " " + cDim.Render(pad(ok, w-2)) + "\n")
	}
	for _, s := range r.Skipped {
		b.WriteString("  " + cYellow.Render("?") + " " + cDim.Render(pad(s, w-2)) + "\n")
	}

	// The event log, newest first.
	b.WriteString("\n" + cHead.Render("  CHANGES WHILE WATCHING") + "\n")
	if len(m.events) == 0 {
		b.WriteString(cDim.Render(fmt.Sprintf("  none in %d run%s — leave this open to catch an intermittent fault", m.runs, plural(m.runs))) + "\n")
	}
	for i := len(m.events) - 1; i >= 0; i-- {
		e := m.events[i]
		when := cDim.Render(e.at.Format("15:04:05"))
		if e.cleared {
			b.WriteString("  " + when + " " + cGreen.Render("cleared ") + cDim.Render(pad(e.f.Title, w-20)) + "\n")
		} else {
			st := cYellow
			if e.f.Severity == doctor.Critical {
				st = cRed
			}
			b.WriteString("  " + when + " " + st.Render("appeared") + " " + pad(e.f.Title, w-20) + "\n")
		}
	}
	return b.String()
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// wrapText breaks s at spaces into lines of at most w cells.
func wrapText(s string, w int) []string {
	if w < 10 || len(s) <= w {
		return []string{s}
	}
	var lines []string
	cur := ""
	for _, word := range strings.Split(s, " ") {
		if cur != "" && len(cur)+1+len(word) > w {
			lines = append(lines, cur)
			cur = ""
		}
		if cur != "" {
			cur += " "
		}
		cur += word
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}
