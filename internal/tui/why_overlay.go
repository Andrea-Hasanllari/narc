package tui

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/why"
	tea "github.com/charmbracelet/bubbletea"
)

// WhyModel is `narc why` inside the app: the layer walk for whatever row the
// cursor was on, drawn as it happens.
//
// It is the reason the panels live in one program. A sweep finds a host, the
// conns table shows a connection; the next question is always "so is it
// working?", and answering it used to mean leaving the panel, copying an
// address and typing a second command.
type WhyModel struct {
	host    string // as asked, for "run again"
	port    int
	target  string
	cancel  context.CancelFunc
	events  chan why.Progress
	done    chan *why.Report
	p       why.Progress
	report  *why.Report
	started time.Time
	frame   int

	width, height int
}

// Each message names the walk it comes from. The app hands them to whichever
// walk is on the screen, and the verdict of one that was closed a moment ago
// appeared under the next host's name (F115).
type whyProgressMsg struct {
	from *WhyModel
	p    why.Progress
}
type whyDoneMsg struct {
	from *WhyModel
	r    *why.Report
}
type whySpinMsg struct{ from *WhyModel }

// NewWhyModel starts a walk to host (and port, when non-zero). dsn is what
// `narc why` reads from $NARC_DSN: the walk includes the database's own health
// when the target is that database.
func NewWhyModel(host string, port int, dsn string) *WhyModel {
	t := why.Target{Host: host, Port: port, IsAddr: net.ParseIP(host) != nil}
	m := &WhyModel{
		target:  t.String(),
		events:  make(chan why.Progress, 64),
		done:    make(chan *why.Report, 1),
		started: time.Now(),
		p:       why.Progress{Target: t.String(), Active: why.LayerDNS},
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	opts := why.DefaultOptions()
	opts.DSN = dsn
	opts.Progress = func(p why.Progress) {
		select {
		case m.events <- p:
		default: // a slow screen drops frames, never the walk
		}
	}
	go func() { m.done <- why.Run(ctx, t, opts) }()
	return m
}

func (m *WhyModel) Init() tea.Cmd {
	return tea.Batch(m.wait(), m.spin())
}

func (m *WhyModel) wait() tea.Cmd {
	return func() tea.Msg {
		select {
		case p := <-m.events:
			return whyProgressMsg{m, p}
		case r := <-m.done:
			return whyDoneMsg{m, r}
		}
	}
}

func (m *WhyModel) spin() tea.Cmd {
	return tea.Tick(80*time.Millisecond, func(time.Time) tea.Msg { return whySpinMsg{m} })
}

// Close abandons a walk still in flight.
func (m *WhyModel) Close() { m.cancel() }

func (m *WhyModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case whyProgressMsg:
		if msg.from != m {
			return m, nil
		}
		m.p = msg.p
		return m, m.wait()
	case whyDoneMsg:
		if msg.from == m {
			m.report = msg.r
		}
	case whySpinMsg:
		if msg.from == m && m.report == nil {
			m.frame++
			return m, m.spin()
		}
	}
	return m, nil
}

var whySpinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

var whyRows = []string{why.LayerDNS, why.LayerL3, why.LayerL4, why.LayerTLS, why.LayerApp, why.LayerDep, why.LayerSelf}

func (m *WhyModel) View() string { return clampFrame(m.render(), m.width, m.height) }

func (m *WhyModel) render() string {
	var b strings.Builder
	elapsed := time.Since(m.started)
	layers := m.p.Layers
	if m.report != nil {
		layers, elapsed = m.report.Layers, m.report.Elapsed
	}
	b.WriteString(cTitle.Render("  why ") + cCyan.Render(m.target) +
		cDim.Render("   "+elapsed.Round(100*time.Millisecond).String()) + "\n\n")

	decided := map[string]why.Layer{}
	for _, l := range layers {
		decided[l.Name] = l
	}
	inFlight := map[string]bool{m.p.Active: true}
	switch m.p.Active {
	case why.LayerL3:
		inFlight[why.LayerL4] = true
	case why.LayerTLS:
		inFlight[why.LayerApp] = true
	}
	detailW := m.width - 4 - 5 - 26 - 4
	if detailW < 10 {
		detailW = 10
	}
	for _, name := range whyRows {
		l, ok := decided[name]
		switch {
		case ok:
			subject := l.Subject
			if subject == "" {
				subject = "—"
			}
			// The detail is the explanation, so it wraps under itself rather
			// than ending in "…" (TUI-09).
			for i, line := range wrapText(whyText(l), detailW) {
				if i == 0 {
					b.WriteString("  " + cHead.Render(pad(name, 5)) + cDim.Render(pad(subject, 26)) + "  " +
						whyMark(l.Status) + " " + pad(line, detailW) + "\n")
					continue
				}
				b.WriteString(strings.Repeat(" ", 2+5+26+2+2) + pad(line, detailW) + "\n")
			}
			if l.Finding != nil && (l.Status == why.Broken || l.Status == why.Degraded) {
				for _, line := range wrapText("→ "+l.Finding.Remedy, m.width-10) {
					b.WriteString("        " + cCyan.Render(line) + "\n")
				}
			}
			for _, f := range l.Extra {
				for _, line := range wrapText("· "+f.Title, m.width-10) {
					b.WriteString("        " + cDim.Render(line) + "\n")
				}
			}
		case m.report == nil && (inFlight[name] || name == why.LayerSelf):
			b.WriteString("  " + cHead.Render(pad(name, 5)) + pad("", 26) + "  " +
				cCyan.Render(whySpinner[m.frame%len(whySpinner)]) + cDim.Render(" …") + "\n")
		default:
			b.WriteString("  " + cDim.Render(pad(name, 5)+pad("", 26)+"  ·") + "\n")
		}
	}

	if m.report != nil {
		b.WriteString("\n")
		st, mark := cGreen, "✓"
		switch {
		case m.report.Culprit != "":
			st, mark = cRed, "✗"
		case m.report.ExitCode() == 1:
			st, mark = cYellow, "⚠"
		case m.report.ExitCode() != 0:
			st, mark = cYellow, "?"
		}
		for i, line := range wrapText(m.report.Verdict, m.width-14) {
			lead := "            "
			if i == 0 {
				lead = "  " + st.Render(mark) + cDim.Render(" verdict ")
			}
			b.WriteString(lead + st.Bold(true).Render(line) + "\n")
		}
	}
	b.WriteString("\n" + cDim.Render("  esc back   r run again"))
	return b.String()
}

func whyMark(s why.Status) string {
	switch s {
	case why.Broken:
		return cRed.Render("✗")
	case why.Degraded:
		return cYellow.Render("⚠")
	case why.Skipped:
		return cYellow.Render("?")
	case why.Unreached, why.NA:
		return cDim.Render("·")
	}
	return cGreen.Render("✓")
}

func whyText(l why.Layer) string {
	if l.Finding != nil && (l.Status == why.Broken || l.Status == why.Degraded) {
		return l.Finding.Title
	}
	if l.Detail != "" {
		return l.Detail
	}
	switch l.Status {
	case why.Unreached:
		return "not reached — an earlier layer broke"
	case why.NA:
		return "n/a"
	}
	return ""
}
