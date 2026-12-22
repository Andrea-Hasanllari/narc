package tui

import (
	"context"
	"github.com/charmbracelet/x/ansi"

	"fmt"
	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/charmbracelet/lipgloss"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/path"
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

	// The LIVE panel: a once-a-second ping to the gateway and, when it is a
	// different machine, the resolver. Started when the first run has located
	// them; stopped by Close.
	scanOpts   scan.Options
	liveIPs    []string
	liveLabels []string // GATEWAY / DNS, one per liveIPs entry
	live       map[string]*hostHist
	liveCancel context.CancelFunc
	liveCh     <-chan scan.Sample

	// sockets is the Conns tab's latest report, lent by the app for the
	// SOCKETS panel; nil until one has been read.
	sockets *conns.Report

	width, height int
}

type doctorEvent struct {
	at      time.Time
	cleared bool
	f       doctor.Finding
}

type doctorReportMsg struct{ r *doctor.Report }
type doctorTickMsg int // the run it follows
type doctorSampleMsg scan.Sample

// doctorSameBoxMsg says the LIVE panel's resolver is the gateway itself,
// under another address.
type doctorSameBoxMsg struct{ ip string }

// maxEvents bounds the log; it is a view, not a record (that is `baseline`).
const maxEvents = 200

func NewDoctorModel(opts doctor.Options, interval time.Duration, scanOpts scan.Options) *DoctorModel {
	return &DoctorModel{opts: opts, interval: interval, scanOpts: scanOpts,
		active: map[string]doctor.Finding{}, live: map[string]*hostHist{}}
}

// startLive begins sampling the gateway and resolver once doctor has said
// what they are. A loopback resolver (systemd-resolved's 127.0.0.53) is this
// machine, and pinging it would only measure the kernel.
func (m *DoctorModel) startLive(r *doctor.Report) tea.Cmd {
	if m.liveCancel != nil {
		return nil
	}
	// A point-to-point default (wg0, tun0) has no gateway to sample; the
	// resolver still is one.
	if r.Gateway != "" {
		m.liveIPs, m.liveLabels = []string{r.Gateway}, []string{"GATEWAY"}
	}
	var check tea.Cmd
	for _, res := range r.Resolvers {
		if ip := net.ParseIP(res); ip != nil && !ip.IsLoopback() && res != r.Gateway {
			m.liveIPs, m.liveLabels = append(m.liveIPs, res), append(m.liveLabels, "DNS")
			if gw := r.Gateway; gw != "" {
				check = func() tea.Msg {
					// The probe goes first: it is what puts the resolver's
					// next hop in the neighbour table.
					hop := answersAtFirstHop(res)
					if sameBox(gw, res, scan.NeighborMACs(), hop) {
						return doctorSameBoxMsg{res}
					}
					return nil
				}
			}
			break
		}
	}
	if len(m.liveIPs) == 0 {
		return nil
	}
	for _, ip := range m.liveIPs {
		m.live[ip] = &hostHist{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.liveCancel = cancel
	m.liveCh = (&scan.Monitor{IPs: m.liveIPs, Interval: time.Second, Opts: m.scanOpts}).Run(ctx)
	return tea.Batch(m.waitLive(), check)
}

// sameBox reports whether the resolver res is the gateway gw under another
// address — typically the router's IPv6 address beside its IPv4 one. The
// LIVE panel then tracks one machine twice, sample for sample, and its DNS
// row read as a second, independent measurement (F54).
//
// An on-link resolver is judged by its own MAC. An off-link one has no
// neighbour entry of its own; it is the gateway when it answers a probe
// limited to one hop — so it is the first router, not something beyond it —
// and the first router of its family has the gateway's MAC. A Pi-hole on the
// LAN has its own MAC; 8.8.8.8 does not answer at hop 1.
func sameBox(gw, res string, macs map[string]string, answeredFirstHop bool) bool {
	gwMAC := macs[gw]
	if gwMAC == "" {
		return false
	}
	if mac, ok := macs[res]; ok {
		return mac == gwMAC
	}
	if !answeredFirstHop {
		return false
	}
	resV6 := net.ParseIP(res).To4() == nil
	for ip, mac := range macs {
		if p := net.ParseIP(ip); p != nil && mac == gwMAC && (p.To4() == nil) == resV6 {
			return true
		}
	}
	return false
}

// answersAtFirstHop sends one echo with a hop limit of 1 and reports whether
// the destination itself answered.
func answersAtFirstHop(ip string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hops, err := path.Trace(ctx, ip, path.Options{MaxHops: 1, ProbeTimeout: 800 * time.Millisecond, MaxSilent: 1})
	return err == nil && len(hops) == 1 && hops[0].Dest
}

func (m *DoctorModel) waitLive() tea.Cmd {
	ch := m.liveCh
	return func() tea.Msg {
		s, ok := <-ch
		if !ok {
			return nil
		}
		return doctorSampleMsg(s)
	}
}

// Close stops the LIVE sampling.
func (m *DoctorModel) Close() {
	if m.liveCancel != nil {
		m.liveCancel()
	}
}

// SetSockets lends the tab the latest socket report for its SOCKETS panel.
func (m *DoctorModel) SetSockets(r *conns.Report) { m.sockets = r }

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

// nextTick is the tick that may start the next automatic run. It names the run
// it follows, so when r has run the checks in between, the older tick is stale.
func (m *DoctorModel) nextTick() doctorTickMsg { return doctorTickMsg(m.runs) }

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
		// Until r is pressed, a refused login is repeated, not retried.
		m.opts.LoginRefused = msg.r.LoginRefused
		due := m.nextTick()
		next := tea.Tick(m.interval, func(time.Time) tea.Msg { return due })
		return m, tea.Batch(next, m.startLive(msg.r))
	case doctorSameBoxMsg:
		for i, ip := range m.liveIPs {
			if ip == msg.ip {
				m.liveLabels[i] = "DNS@GW"
			}
		}
	case doctorSampleMsg:
		if h, ok := m.live[msg.IP]; ok {
			h.add(scan.Sample(msg))
		}
		return m, m.waitLive()
	case doctorTickMsg:
		if !m.running && msg == m.nextTick() {
			m.running = true
			return m, m.run()
		}
	case tea.KeyMsg:
		if msg.String() == "r" && !m.running {
			m.running = true
			m.opts.LoginRefused = nil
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

// render lays the tab out as panels: what doctor found on the left; on the
// right, the live readings, the socket table in one paragraph, and the log.
// Below 96 columns the panels stack.
func (m *DoctorModel) render() string {
	if m.report == nil {
		return cDim.Render("  running doctor — link, gateway, DNS, sockets, conflicts, TLS…")
	}
	w, h := m.width, m.height
	if w < 40 {
		w = 40
	}
	if h < 12 {
		h = 12
	}
	if w < 96 {
		live := m.liveLines(w - 4)
		socks := m.socketLines(w - 4)
		left := m.verdictLines(w - 4)
		// No room for the log as its own panel; it is the reason to leave the
		// tab open, so it goes first under the verdict rather than nowhere.
		left = append(left[:2:2], append(append([]string{cHead.Render("CHANGES")}, m.eventLines(w - 4)[:1]...), left[2:]...)...)
		rest := h - (len(live) + 2) - (len(socks) + 2)
		return strings.Join([]string{
			panel("DOCTOR", left, w, maxInt(rest, 5)),
			panel("LIVE", live, w, len(live)+2),
			panel("SOCKETS", socks, w, len(socks)+2),
		}, "\n")
	}
	lw := w * 9 / 20
	rw := w - lw - 1
	live := m.liveLines(rw - 4)
	socks := m.socketLines(rw - 4)
	logH := h - (len(live) + 2) - (len(socks) + 2)
	right := strings.Join([]string{
		panel("LIVE", live, rw, len(live)+2),
		panel("SOCKETS", socks, rw, len(socks)+2),
		panel("CHANGES WHILE WATCHING", m.eventLines(rw-4), rw, maxInt(logH, 3)),
	}, "\n")
	left := panel("DOCTOR", m.verdictLines(lw-4), lw, h)
	return lipgloss.JoinHorizontal(lipgloss.Top, left, " ", right)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// panel draws lines in a rounded box exactly w wide and h tall, with the
// title set into the top edge.
func panel(title string, lines []string, w, h int) string {
	inner := w - 4
	if inner < 1 || h < 2 {
		return ""
	}
	t := " " + title + " "
	fill := w - 3 - textWidth(t)
	if fill < 0 {
		t, fill = "", w-3
	}
	var b strings.Builder
	b.WriteString(cBorder.Render("╭─") + cHead.Render(t) + cBorder.Render(strings.Repeat("─", fill)+"╮") + "\n")
	for i := 0; i < h-2; i++ {
		line := ""
		if i < len(lines) {
			line = lines[i]
		}
		if i == h-3 && len(lines) > h-2 {
			line = cDim.Render(fmt.Sprintf("… %d more", len(lines)-(h-3)))
		}
		b.WriteString(cBorder.Render("│") + " " + pad(line, inner) + " " + cBorder.Render("│") + "\n")
	}
	b.WriteString(cBorder.Render("╰" + strings.Repeat("─", w-2) + "╯"))
	return b.String()
}

func (m *DoctorModel) verdictLines(w int) []string {
	r := m.report
	var out []string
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
		v := cRed.Bold(true).Render(fmt.Sprintf("✗ %d critical", crit))
		if warn > 0 {
			v += cYellow.Render(fmt.Sprintf(" · %d warning", warn))
		}
		out = append(out, v)
	case warn > 0:
		out = append(out, cYellow.Bold(true).Render(fmt.Sprintf("⚠ %d warning", warn)))
	default:
		out = append(out, cGreen.Bold(true).Render("✓ nothing wrong found"))
	}
	status := fmt.Sprintf("checked %s ago · every %s · r re-run", time.Since(m.last).Truncate(time.Second), m.interval)
	if m.running {
		status = "checking…"
	}
	out = append(out, cDim.Render(status), "")

	fs := append([]doctor.Finding(nil), r.Findings...)
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Severity > fs[j].Severity })
	for _, f := range fs {
		mark, st := cYellow.Render("⚠"), cYellow
		if f.Severity == doctor.Critical {
			mark, st = cRed.Render("✗"), cRed
		}
		for i, line := range wrapText(f.Title, w-2) {
			if i == 0 {
				out = append(out, mark+" "+st.Render(line))
			} else {
				out = append(out, "  "+st.Render(line))
			}
		}
		for _, line := range wrapText("→ "+f.Remedy, w-4) {
			out = append(out, "  "+cCyan.Render(line))
		}
	}
	if len(fs) > 0 {
		out = append(out, "")
	}
	item := func(mark, text string) {
		for i, line := range wrapText(text, w-2) {
			if i == 0 {
				out = append(out, mark+" "+cDim.Render(line))
			} else {
				out = append(out, "  "+cDim.Render(line))
			}
		}
	}
	for _, ok := range r.OK {
		item(cGreen.Render("✓"), ok)
	}
	for _, sk := range r.Skipped {
		item(cYellow.Render("?"), sk)
	}
	return out
}

// liveLines is a latency strip per address doctor depends on — the gateway,
// and the resolver when it has a different address — sampled once a second.
// A resolver that turns out to be the gateway under another address is
// labelled DNS@GW, so two strips that move together read as one machine.
func (m *DoctorModel) liveLines(w int) []string {
	if len(m.liveIPs) == 0 {
		return []string{cDim.Render("no gateway or remote resolver located — nothing to sample")}
	}
	var out []string
	for i, ip := range m.liveIPs {
		label := m.liveLabels[i]
		hist := m.live[ip]
		now := "…"
		if last, ok := hist.last(); ok {
			now = "lost"
			if last.Up {
				now = rttString(last.RTT, 100*time.Microsecond)
			}
		}
		head := cHead.Render(pad(label, 8)) + cDim.Render(pad(ip, 16))
		tail := fmt.Sprintf(" %3.0f%% %s", hist.lossPct(0), pad(now, 8))
		sparkW := w - textWidth(head) - textWidth(tail)
		if sparkW < 4 {
			out = append(out, head+tail)
			continue
		}
		cells := hist.samples
		if len(cells) > sparkW {
			cells = cells[len(cells)-sparkW:]
		}
		var sp strings.Builder
		sp.WriteString(cDim.Render(strings.Repeat("·", sparkW-len(cells))))
		for _, c := range cells {
			sp.WriteString(heatCell(c))
		}
		out = append(out, head+sp.String()+tail)
	}
	return out
}

// socketLines is the socket table in two lines: totals by state, and who
// holds them. The Conns tab has the rows.
func (m *DoctorModel) socketLines(w int) []string {
	r := m.sockets
	if r == nil {
		return []string{cDim.Render("reading the socket table…")}
	}
	states, procs := map[string]int{}, map[string]int{}
	for _, s := range r.Sockets {
		states[s.State]++
		if s.Process != "" {
			procs[s.Process]++
		}
	}
	line1 := fmt.Sprintf("%d sockets", len(r.Sockets))
	for _, kv := range topN(states, 4) {
		line1 += fmt.Sprintf(" · %s %d", kv.k, kv.n)
	}
	top := "top:"
	for _, kv := range topN(procs, 4) {
		top += fmt.Sprintf(" %s %d ·", kv.k, kv.n)
	}
	out := []string{line1, cDim.Render(strings.TrimSuffix(top, " ·"))}
	if len(r.Flags) > 0 {
		out = append(out, cRed.Render("⚠ "+strings.Join(r.Flags, " · ")))
	}
	return out
}

type kn struct {
	k string
	n int
}

func topN(m map[string]int, n int) []kn {
	var out []kn
	for k, v := range m {
		out = append(out, kn{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].n != out[j].n {
			return out[i].n > out[j].n
		}
		return out[i].k < out[j].k
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (m *DoctorModel) eventLines(w int) []string {
	if len(m.events) == 0 {
		return []string{cDim.Render(fmt.Sprintf("nothing yet in %d run%s.", m.runs, plural(m.runs))),
			cDim.Render("leave this open: a fault that comes and goes"),
			cDim.Render("leaves a line here when it appears and clears.")}
	}
	var out []string
	for i := len(m.events) - 1; i >= 0; i-- {
		e := m.events[i]
		when := cDim.Render(e.at.Format("15:04:05") + " ")
		if e.cleared {
			out = append(out, when+cGreen.Render("cleared  ")+cDim.Render(e.f.Title))
			continue
		}
		st := cYellow
		if e.f.Severity == doctor.Critical {
			st = cRed
		}
		out = append(out, when+st.Render("appeared ")+e.f.Title)
	}
	return out
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// wrapText breaks s at spaces into lines of at most w cells.
func wrapText(s string, w int) []string {
	// Display width, not bytes: "—", "·" and "µ" are several bytes each, and
	// counting them as such wrapped lines well short of the edge.
	if w < 10 || ansi.StringWidth(s) <= w {
		return []string{s}
	}
	var lines []string
	cur := ""
	for _, word := range strings.Split(s, " ") {
		if cur != "" && ansi.StringWidth(cur)+1+ansi.StringWidth(word) > w {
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
