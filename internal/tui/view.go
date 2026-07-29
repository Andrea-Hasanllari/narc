package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"narc/internal/scan"
	"narc/internal/snapshot"
)

var (
	cTitle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("63"))
	cDim    = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	cHead   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("250"))
	cGreen  = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	cYellow = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	cRed    = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	cCyan   = lipgloss.NewStyle().Foreground(lipgloss.Color("80"))
	cOrange = lipgloss.NewStyle().Foreground(lipgloss.Color("208"))
	cSelBg  = lipgloss.NewStyle().Background(lipgloss.Color("236"))
)

// column widths
const (
	wStat  = 3
	wIP    = 15
	wHost  = 22
	wSrc   = 5
	wMAC   = 17
	wRTT   = 8
	wPorts = 22
)

func (m *Model) View() string {
	if m.err != nil {
		return cRed.Render("error: "+m.err.Error()) + "\n"
	}
	if m.watching {
		return m.watchView()
	}
	if m.detailing {
		return m.detailView()
	}
	var b strings.Builder
	b.WriteString(m.header())
	b.WriteString("\n\n")
	b.WriteString(m.table())
	b.WriteString("\n")
	b.WriteString(m.footer())
	return b.String()
}

func (m *Model) header() string {
	elapsed := time.Since(m.start).Truncate(100 * time.Millisecond)
	var status string
	if m.scanning {
		status = cYellow.Render(fmt.Sprintf("scanning %d/%d  %s", m.done, m.total, elapsed))
	} else {
		status = cGreen.Render(fmt.Sprintf("done %d hosts in %s", len(aliveOnly(m.hosts)), elapsed))
	}

	var n, gone, chg int
	for _, c := range m.diff {
		switch c {
		case snapshot.New:
			n++
		case snapshot.Gone:
			gone++
		case snapshot.Changed:
			chg++
		}
	}
	diffStr := ""
	if !m.scanning && m.prev != nil {
		parts := []string{}
		if n > 0 {
			parts = append(parts, cGreen.Render(fmt.Sprintf("+%d new", n)))
		}
		if gone > 0 {
			parts = append(parts, cRed.Render(fmt.Sprintf("-%d gone", gone)))
		}
		if chg > 0 {
			parts = append(parts, cYellow.Render(fmt.Sprintf("~%d changed", chg)))
		}
		if len(parts) == 0 {
			parts = append(parts, cDim.Render("no change vs last sweep"))
		}
		diffStr = "  ·  " + strings.Join(parts, " ")
	}

	title := cTitle.Render("narc") + cDim.Render(" · subnet ") + cCyan.Render(m.cidr)
	return title + "   " + status + diffStr
}

func pad(s string, w int) string {
	if w <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) > w {
		if w <= 1 {
			return string(r[:w])
		}
		return string(r[:w-1]) + "…"
	}
	return s + strings.Repeat(" ", w-len(r))
}

func (m *Model) table() string {
	head := strings.Join([]string{
		pad("", wStat), pad("IP", wIP), pad("HOSTNAME", wHost), pad("SRC", wSrc),
		pad("MAC", wMAC), pad("RTT", wRTT), pad("PORTS", wPorts), "FLAGS",
	}, " ")

	rows := m.visibleRows()
	var b strings.Builder
	b.WriteString(cHead.Render(head))
	b.WriteString("\n")

	if len(rows) == 0 {
		if m.scanning {
			b.WriteString(cDim.Render("  probing…"))
		} else {
			b.WriteString(cDim.Render("  no responding hosts"))
		}
		return b.String()
	}

	// keep the selected row in view with a simple window
	maxRows := m.height - 7
	if maxRows < 3 {
		maxRows = 3
	}
	start := 0
	if m.selected >= maxRows {
		start = m.selected - maxRows + 1
	}
	end := start + maxRows
	if end > len(rows) {
		end = len(rows)
	}

	for vi := start; vi < end; vi++ {
		i := rows[vi]
		line := m.rowString(i)
		if vi == m.selected {
			if m.width > 2 {
				line = cSelBg.Render(pad(stripANSI(line), m.width-1))
			} else {
				line = cSelBg.Render(stripANSI(line))
			}
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	if end < len(rows) {
		b.WriteString(cDim.Render(fmt.Sprintf("  … %d more", len(rows)-end)))
	}
	return b.String()
}

func (m *Model) rowString(i int) string {
	h := m.hosts[i]
	ch := m.diff[h.IP]

	dot := cGreen.Render("●")
	switch {
	case ch == snapshot.Gone:
		dot = cRed.Render("✗")
	case !h.Alive:
		dot = cDim.Render("·")
	case !h.ICMP:
		dot = cYellow.Render("●") // alive on TCP only
	}

	rtt := "-"
	if h.ICMP {
		rtt = h.RTT.Truncate(10 * time.Microsecond).String()
	}

	flags := []string{}
	for _, f := range h.Flags {
		flags = append(flags, cRed.Render(f))
	}
	switch ch {
	case snapshot.New:
		flags = append(flags, cGreen.Render("NEW"))
	case snapshot.Gone:
		flags = append(flags, cRed.Render("GONE"))
	case snapshot.Changed:
		flags = append(flags, cYellow.Render("CHANGED"))
	}

	host := h.Hostname
	if host == "" {
		host = "—"
	}
	hostCell := pad(host, wHost)
	if h.NameSrc == "ptr?" { // unconfirmed PTR (likely router-fabricated) → dim it
		hostCell = cDim.Render(hostCell)
	}

	srcCell := cDim.Render(pad("—", wSrc))
	switch h.NameSrc {
	case "nb", "mdns":
		srcCell = cCyan.Render(pad(h.NameSrc, wSrc)) // trustworthy local name
	case "dns":
		srcCell = cGreen.Render(pad("dns", wSrc)) // forward-confirmed PTR
	case "ptr?":
		srcCell = cYellow.Render(pad("ptr?", wSrc)) // unconfirmed PTR
	}

	mac := h.MAC
	if mac == "" {
		mac = "—"
	}

	// status column: a 1-wide dot padded out to wStat manually (ANSI-safe)
	statCol := dot + strings.Repeat(" ", wStat-1)

	return strings.Join([]string{
		statCol,
		pad(h.IP, wIP),
		hostCell,
		srcCell,
		pad(mac, wMAC),
		pad(rtt, wRTT),
		pad(portsString(h.OpenPorts), wPorts),
		strings.Join(flags, " "),
	}, " ")
}

func (m *Model) footer() string {
	if m.filtering {
		return cYellow.Render("filter: ") + m.filter + cDim.Render("  (enter/esc to apply)")
	}
	keys := []string{"q quit", "r rescan", "w watch", "enter detail", "s sort:" + m.sortBy.String(), "/ filter", "↑↓ move"}
	hint := cDim.Render(strings.Join(keys, "   "))
	if m.filter != "" {
		hint = cYellow.Render("filter='"+m.filter+"'  ") + hint
	}
	return hint
}

// ---- watch mode -----------------------------------------------------------

const (
	wWatchHost = 18
	wLoss      = 5
	wWatchRTT  = 8
)

func (m *Model) watchView() string {
	var b strings.Builder

	title := cTitle.Render("narc") + cDim.Render(" · watching ") + cCyan.Render(m.cidr)
	elapsed := time.Since(m.watchStart).Truncate(time.Second)
	status := cGreen.Render(fmt.Sprintf("%d hosts · 1s · %s", len(m.watchHosts), elapsed))
	legend := cDim.Render("fast ") + cGreen.Render("▇") + cYellow.Render("▇") +
		cOrange.Render("▇") + cDim.Render(" slow · down ") + cRed.Render("░")
	b.WriteString(title + "   " + status + "   " + legend)
	b.WriteString("\n\n")

	heatW := m.heatWidth()
	head := strings.Join([]string{
		pad("", wStat), pad("IP", wIP), pad("HOST", wWatchHost),
		pad(fmt.Sprintf("LAST %ds", heatW), heatW), pad("LOSS", wLoss), "RTT",
	}, " ")
	b.WriteString(cHead.Render(head))
	b.WriteString("\n")

	if len(m.watchHosts) == 0 {
		b.WriteString(cDim.Render("  nothing alive to watch"))
		b.WriteString("\n\n")
		b.WriteString(cDim.Render("q quit   w/esc back   ↑↓ move"))
		return b.String()
	}

	maxRows := m.height - 7
	if maxRows < 3 {
		maxRows = 3
	}
	start := 0
	if m.selected >= maxRows {
		start = m.selected - maxRows + 1
	}
	end := start + maxRows
	if end > len(m.watchHosts) {
		end = len(m.watchHosts)
	}
	for vi := start; vi < end; vi++ {
		line := m.watchRow(m.watchHosts[vi], heatW)
		if vi == m.selected {
			line = cSelBg.Render(stripANSI(line))
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	if end < len(m.watchHosts) {
		b.WriteString(cDim.Render(fmt.Sprintf("  … %d more\n", len(m.watchHosts)-end)))
	}

	b.WriteString("\n")
	b.WriteString(cDim.Render("q quit   w/esc back   ↑↓ move"))
	return b.String()
}

// heatWidth is how many sample cells fit on a row given the terminal width.
func (m *Model) heatWidth() int {
	fixed := wStat + 1 + wIP + 1 + wWatchHost + 1 + 1 + wLoss + 1 + wWatchRTT
	w := m.width - fixed
	if w < 10 {
		w = 10
	}
	if w > histCap {
		w = histCap
	}
	return w
}

func (m *Model) watchRow(h scan.Host, heatW int) string {
	hist := m.hist[h.IP]
	last, hasLast := hist.last()

	dot := cDim.Render("·")
	if hasLast {
		if last.Up {
			dot = cGreen.Render("●")
		} else {
			dot = cRed.Render("✗")
		}
	}

	name := h.Hostname
	if name == "" {
		name = "—"
	}

	cells := hist.samples
	if len(cells) > heatW {
		cells = cells[len(cells)-heatW:]
	}
	var heat strings.Builder
	for i := 0; i < heatW-len(cells); i++ {
		heat.WriteString(cDim.Render("·")) // not yet sampled
	}
	for _, s := range cells {
		heat.WriteString(heatCell(s))
	}

	loss := hist.lossPct(heatW)
	lossStr := fmt.Sprintf("%3.0f%%", loss)
	switch {
	case loss == 0:
		lossStr = cGreen.Render(pad(lossStr, wLoss))
	case loss < 10:
		lossStr = cYellow.Render(pad(lossStr, wLoss))
	default:
		lossStr = cRed.Render(pad(lossStr, wLoss))
	}

	rtt := "-"
	if hasLast && last.Up {
		rtt = last.RTT.Truncate(100 * time.Microsecond).String()
	}

	statCol := dot + strings.Repeat(" ", wStat-1)
	return strings.Join([]string{
		statCol,
		pad(h.IP, wIP),
		pad(name, wWatchHost),
		heat.String(),
		lossStr,
		pad(rtt, wWatchRTT),
	}, " ")
}

// heatCell colors one ping by liveness and latency: green→yellow→orange as RTT
// climbs, a red light-shade block when the probe was lost.
func heatCell(s scan.Sample) string {
	if !s.Up {
		return cRed.Render("░")
	}
	switch {
	case s.RTT < 10*time.Millisecond:
		return cGreen.Render("▇")
	case s.RTT < 50*time.Millisecond:
		return cYellow.Render("▇")
	default:
		return cOrange.Render("▇")
	}
}

// stripANSI removes color codes so a selected-row background fills cleanly.
func stripANSI(s string) string {
	var b strings.Builder
	inEsc := false
	for _, r := range s {
		if r == '\x1b' {
			inEsc = true
			continue
		}
		if inEsc {
			if r == 'm' {
				inEsc = false
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
