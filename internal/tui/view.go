package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/Andrea-Hasanllari/narc/internal/oui"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/snapshot"
)

// The palette, as light/dark pairs. The colours used to be nine fixed
// 256-colour indices chosen on a dark terminal: column titles in near-white and
// a near-black selection bar, which on a light background is an invisible
// header over a dark slab. lipgloss asks the terminal which it is.
//
// Dim is 243 on light, not 245: 245 (#8a8a8a) on white is 3.5:1, below the
// 4.5:1 body text needs, and on a healthy host the whole ✓ list is dim (CHK-03).
func ac(light, dark string) lipgloss.AdaptiveColor {
	return lipgloss.AdaptiveColor{Light: light, Dark: dark}
}

var (
	cTitle  = lipgloss.NewStyle().Bold(true).Foreground(ac("56", "63"))
	cDim    = lipgloss.NewStyle().Foreground(ac("243", "240"))
	cHead   = lipgloss.NewStyle().Bold(true).Foreground(ac("238", "250"))
	cGreen  = lipgloss.NewStyle().Foreground(ac("28", "42"))
	cYellow = lipgloss.NewStyle().Foreground(ac("130", "214"))
	cRed    = lipgloss.NewStyle().Foreground(ac("160", "203"))
	cCyan   = lipgloss.NewStyle().Foreground(ac("30", "80"))
	cOrange = lipgloss.NewStyle().Foreground(ac("166", "208"))
	cSelBg  = lipgloss.NewStyle().Background(ac("254", "236"))
	cBorder = lipgloss.NewStyle().Foreground(ac("250", "238"))
	cTab    = lipgloss.NewStyle().Bold(true).Foreground(ac("231", "231")).Background(ac("56", "63"))
)

// column widths
const (
	wStat  = 3
	wIP    = 15
	wHost  = 22
	wSrc   = 5
	wMAC   = 17
	wVend  = 16
	wRTT   = 8
	wPorts = 22
)

func (m *Model) View() string { return clampFrame(m.render(), m.width, m.height) }

func (m *Model) render() string {
	if m.err != nil {
		return cRed.Render("error: "+m.err.Error()) + "\n"
	}
	if m.showHelp {
		return m.helpView()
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
	var status string
	if m.scanning {
		elapsed := time.Since(m.start).Truncate(100 * time.Millisecond)
		status = cYellow.Render(fmt.Sprintf("scanning %d/%d  %s", m.done, m.total, elapsed))
	} else {
		status = cGreen.Render(fmt.Sprintf("done %d hosts in %s",
			len(aliveOnly(m.hosts)), m.elapsed.Truncate(100*time.Millisecond)))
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

	note := ""
	switch {
	case m.snapErr != nil:
		note = "  ·  " + cRed.Render("snapshot not saved: "+m.snapErr.Error())
	case m.noSnapshot && !m.scanning:
		note = "  ·  " + cDim.Render("not recorded (--no-snapshot)")
	}

	title := cTitle.Render("narc") + cDim.Render(" · subnet ") + cCyan.Render(m.cidr)
	return title + "   " + status + diffStr + note
}

// Columns of the host table, by index.
const (
	cStat = iota
	cIP
	cHost
	cSrc
	cMAC
	cVendor
	cRTT
	cPorts
	cFlags
)

// layout sizes the columns for this terminal.
//
// The widths used to be constants adding up to 100 cells before FLAGS began,
// so at the 80 columns a terminal opens with, the column that says NEW, GONE
// and CHANGED — the reason to run a second sweep at all — was off the edge.
// FLAGS is now sized first, to the widest flag actually on screen, and is the
// one column no step below is allowed to touch.
func (m *Model) layout(rows []int) []col {
	flagsW := len("FLAGS")
	for _, i := range rows {
		if w := ansi.StringWidth(m.flagsString(m.hosts[i])); w > flagsW {
			flagsW = w
		}
	}
	cols := []col{
		cStat: {"", 1}, cIP: {"IP", wIP}, cHost: {"HOSTNAME", wHost}, cSrc: {"SRC", wSrc},
		cMAC: {"MAC", wMAC}, cVendor: {"VENDOR", wVend}, cRTT: {"RTT", wRTT}, cPorts: {"PORTS", wPorts}, cFlags: {"FLAGS", flagsW},
	}
	avail := m.width - 1 // the selection bar stops one short of the edge
	if m.width <= 0 {
		return cols // size not known yet; draw at full width
	}
	// What is given up, in order: where a name came from, then width on the
	// name, the port list and the vendor, then the MAC, and only at the very
	// end latency. The vendor outlives the MAC: "Raspberry Pi" says which
	// device it is to a person, and the MAC is one Enter away in the detail.
	return fitColumns(cols, avail, []struct{ col, w int }{
		{cSrc, 0}, {cHost, 16}, {cPorts, 12}, {cVendor, 12}, {cHost, 12}, {cMAC, 0}, {cPorts, 8}, {cVendor, 0}, {cRTT, 0}, {cHost, 8},
	})
}

func (m *Model) table() string {
	rows := m.visibleRows()
	cols := m.layout(rows)

	heads := make([]string, len(cols))
	for i, c := range cols {
		heads[i] = pad(c.title, c.w)
	}
	var b strings.Builder
	b.WriteString(cHead.Render(joinCols(cols, heads)))
	b.WriteString("\n")

	if len(rows) == 0 {
		switch {
		case m.scanning:
			b.WriteString(cDim.Render("  probing…"))
		case m.filter != "":
			b.WriteString(cDim.Render("  nothing matches the filter — esc clears it"))
		default:
			b.WriteString(cDim.Render("  no responding hosts"))
		}
		return b.String()
	}

	start, end := m.cur.window(len(rows), m.pageRows())
	for vi := start; vi < end; vi++ {
		line := m.rowString(rows[vi], cols)
		if vi == m.cur.sel {
			line = highlight(line, m.width-1)
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	if hidden := len(rows) - (end - start); hidden > 0 {
		b.WriteString(cDim.Render(fmt.Sprintf("  %d–%d of %d", start+1, end, len(rows))))
	}
	return b.String()
}

// roleLabel names the two hosts a reader orients by.
func roleLabel(h scan.Host) string {
	switch h.Role {
	case scan.RoleSelf:
		return "this host"
	case scan.RoleGateway:
		return "gateway"
	}
	return ""
}

// flagsString is the FLAGS cell: narc's own anomaly flags, then what changed
// since the previous sweep.
func (m *Model) flagsString(h scan.Host) string {
	flags := []string{}
	if r := roleLabel(h); r != "" {
		flags = append(flags, cCyan.Render(r))
	}
	for _, f := range h.Flags {
		flags = append(flags, cRed.Render(f))
	}
	switch m.diff[h.IP] {
	case snapshot.New:
		flags = append(flags, cGreen.Render("NEW"))
	case snapshot.Gone:
		flags = append(flags, cRed.Render("GONE"))
	case snapshot.Changed:
		flags = append(flags, cYellow.Render("CHANGED"))
	}
	return strings.Join(flags, " ")
}

func (m *Model) rowString(i int, cols []col) string {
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

	rtt := "—"
	if h.ICMP {
		rtt = rttString(h.RTT, 10*time.Microsecond)
	}

	host := h.Hostname
	if host == "" {
		host = "—"
	}
	hostCell := pad(host, cols[cHost].w)
	if h.NameSrc == "ptr?" { // unconfirmed PTR (likely router-fabricated) → dim it
		hostCell = cDim.Render(hostCell)
	}

	srcCell := cDim.Render(pad("—", cols[cSrc].w))
	switch h.NameSrc {
	case "nb", "mdns":
		srcCell = cCyan.Render(pad(h.NameSrc, cols[cSrc].w)) // trustworthy local name
	case "dns":
		srcCell = cGreen.Render(pad("dns", cols[cSrc].w)) // forward-confirmed PTR
	case "ptr?":
		srcCell = cYellow.Render(pad("ptr?", cols[cSrc].w)) // unconfirmed PTR
	}

	mac := h.MAC
	if mac == "" {
		mac = "—"
	}
	vendor := cDim.Render(pad("—", cols[cVendor].w))
	switch h.Vendor {
	case "":
	case oui.Randomized:
		vendor = cDim.Render(pad(h.Vendor, cols[cVendor].w)) // a private address: not a maker
	default:
		vendor = pad(h.Vendor, cols[cVendor].w)
	}

	return joinCols(cols, []string{
		cStat:   dot,
		cIP:     pad(h.IP, cols[cIP].w),
		cHost:   hostCell,
		cSrc:    srcCell,
		cMAC:    pad(mac, cols[cMAC].w),
		cVendor: vendor,
		cRTT:    pad(rtt, cols[cRTT].w),
		cPorts:  pad(portsString(h.OpenPorts), cols[cPorts].w),
		cFlags:  m.flagsString(h),
	})
}

func (m *Model) footer() string {
	if m.filtering {
		return cYellow.Render("filter: ") + m.filter + cDim.Render("▏  enter keeps it · esc clears it")
	}
	keys := []string{"enter detail", "w watch", "r rescan", "s sort:" + m.sortBy.String(), "/ filter", "? help", "q quit"}
	hint := cDim.Render(fitHints(keys, m.width-1-ansi.StringWidth(m.filterNote())))
	return m.filterNote() + hint
}

func (m *Model) filterNote() string {
	if m.filter == "" {
		return ""
	}
	return cYellow.Render("filter='"+m.filter+"'") + "  "
}

// fitHints joins as many key hints as fit in w cells, dropping from the right:
// they are listed most-useful first, and a hint line that wraps pushes the
// table's last row off the screen.
//
// "? help" and "q quit" are kept whatever else is dropped, and dropped last.
// They were at the end of every list, so they went first: at 80 columns the
// conns footer lost both, the two keys a newcomer needs to find the rest and
// to leave (TUI-06).
func fitHints(keys []string, w int) string {
	const sep = "   "
	var body, tail []string
	for _, k := range keys {
		if strings.HasPrefix(k, "? ") || strings.HasPrefix(k, "q ") {
			tail = append(tail, k)
		} else {
			body = append(body, k)
		}
	}
	tailStr := strings.Join(tail, sep)
	room := w
	if w > 0 && tailStr != "" {
		room = w - ansi.StringWidth(tailStr) - len(sep)
	}
	out := ""
	for i, k := range body {
		next := k
		if i > 0 {
			next = sep + k
		}
		if w > 0 && ansi.StringWidth(out+next) > room {
			break
		}
		out += next
	}
	switch {
	case tailStr == "":
		return out
	case out == "":
		if w > 0 && ansi.StringWidth(tailStr) > w {
			return ansi.Truncate(tailStr, w, "")
		}
		return tailStr
	}
	return out + sep + tailStr
}

// helpView lists every key. It replaces the screen rather than overlaying it:
// the list is longer than the one-line footer has room for, which is the whole
// reason it exists.
func (m *Model) helpView() string {
	rows := [][2]string{
		{"↑ ↓  j k", "move"},
		{"PgUp PgDn", "move a page (ctrl+u / ctrl+d: half)"},
		{"g G", "first / last row"},
		{"enter", "host detail: services, certificates, latency"},
		{"w", "watch: ping every host once a second"},
		{"r", "sweep again"},
		{"s", "sort: ip → rtt → ports"},
		{"/", "filter: name, MAC, port, NEW, GONE…"},
		{"esc", "clear the filter, or go back"},
		{"q", "quit"},
		{"", ""},
		{"in host detail", ""},
		{"v", "ask nmap for product versions (slow)"},
		{"o", "OS fingerprint (needs root)"},
		{"r", "probe again"},
	}
	var b strings.Builder
	b.WriteString(cTitle.Render("narc") + cDim.Render(" · keys") + "\n\n")
	for _, r := range rows {
		if r[1] == "" {
			b.WriteString(cHead.Render(r[0]) + "\n")
			continue
		}
		b.WriteString("  " + cCyan.Render(pad(r[0], 16)) + r[1] + "\n")
	}
	b.WriteString("\n" + cDim.Render("any key to go back"))
	return b.String()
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
		pad("", wStat), pad("IP", wIP), pad("HOST", m.watchHostWidth()),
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

	start, end := m.wcur.window(len(m.watchHosts), m.pageRows())
	for vi := start; vi < end; vi++ {
		line := m.watchRow(m.watchHosts[vi], heatW)
		if vi == m.wcur.sel {
			line = highlight(line, m.width-1)
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	if hidden := len(m.watchHosts) - (end - start); hidden > 0 {
		b.WriteString(cDim.Render(fmt.Sprintf("  %d–%d of %d\n", start+1, end, len(m.watchHosts))))
	}

	b.WriteString("\n")
	b.WriteString(cDim.Render("q quit   w/esc back   ↑↓ move"))
	return b.String()
}

// heatWidth is how many sample cells fit on a row given the terminal width.
func (m *Model) heatWidth() int {
	// One cell less than the screen: the selection bar stops short of the edge,
	// and a row that filled the line lost the end of its RTT to it.
	fixed := wStat + 1 + wIP + 1 + m.watchHostWidth() + 1 + 1 + wLoss + 1 + wWatchRTT + 1
	w := m.width - fixed
	if w < 10 {
		w = 10
	}
	if w > histCap {
		w = histCap
	}
	return w
}

// watchHostWidth gives the name column what is left once the address, a
// minimum strip of history and the two readings are paid for. On a narrow
// terminal that is little or nothing — the address identifies the row, and the
// history is what the view is for.
func (m *Model) watchHostWidth() int {
	const minHeat = 10
	rest := wStat + 1 + wIP + 1 + 1 + minHeat + 1 + wLoss + 1 + wWatchRTT + 1
	w := m.width - rest
	if m.width <= 0 || w > wWatchHost {
		return wWatchHost
	}
	if w < 4 {
		return 4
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
	if r := roleLabel(h); r != "" {
		// The watch view has no FLAGS column; the two rows a reader orients
		// by keep their mark in front of the name.
		name = cCyan.Render(r) + " " + name
		if h.Hostname == "" {
			name = cCyan.Render(r)
		}
	}

	// A host the sweep found only by its ARP answer is known not to answer
	// ping. Watching it by ping can only ever show it "down", and a red row at
	// 100% loss reads as a device that just died — when it is sitting there,
	// fine, ignoring ICMP as it did during the sweep. Say that instead, until
	// it answers a ping (then it is an ordinary row).
	if hasFlag(h, scan.FlagARPOnly) && !hist.everUp() {
		note := "answers ARP only — ignores ping, so it can't be watched this way"
		if ansi.StringWidth(note) > heatW {
			note = "ARP only — ignores ping, can't be watched"
		}
		return strings.Join([]string{
			cDim.Render("◌") + strings.Repeat(" ", wStat-1),
			pad(h.IP, wIP),
			pad(name, m.watchHostWidth()),
			cDim.Render(pad(note, heatW)),
			cDim.Render(pad("   —", wLoss)),
			pad("—", wWatchRTT),
		}, " ")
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

	rtt := "—"
	if hasLast && last.Up {
		rtt = rttString(last.RTT, 100*time.Microsecond)
	}

	statCol := dot + strings.Repeat(" ", wStat-1)
	return strings.Join([]string{
		statCol,
		pad(h.IP, wIP),
		pad(name, m.watchHostWidth()),
		heat.String(),
		lossStr,
		pad(rtt, wWatchRTT),
	}, " ")
}

func hasFlag(h scan.Host, flag string) bool {
	for _, f := range h.Flags {
		if f == flag {
			return true
		}
	}
	return false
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
