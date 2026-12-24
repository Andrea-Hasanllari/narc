package tui

import (
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// conns panel column widths
const (
	wCProto  = 5
	wCLocal  = 22
	wCRemote = 22
	wCState  = 12
	wCPID    = 7
	wCProc   = 15
	wCRxq    = 6
	wCTxq    = 6
)

// sortSocketsBy orders sockets so flagged ones lead — the anomalies are what
// you came to see — and sockets nobody owns trail, then by the chosen column.
func sortSocketsBy(s []conns.Socket, by connSort) {
	sort.SliceStable(s, func(i, j int) bool {
		a, b := s[i], s[j]
		if fa, fb := len(a.Flags) > 0, len(b.Flags) > 0; fa != fb {
			return fa
		}
		// An empty process name used to sort first, which put every socket
		// narc could not attribute at the top of the screen.
		if oa, ob := a.Process != "", b.Process != ""; oa != ob {
			return oa
		}
		switch by {
		case connSortState:
			if a.State != b.State {
				return a.State < b.State
			}
		case connSortRemote:
			if a.RemoteAddr != b.RemoteAddr {
				return a.RemoteAddr < b.RemoteAddr
			}
		case connSortRTT:
			// Slowest first, and a socket with no measurement after all that have one.
			ra, rb := sockRTT(a), sockRTT(b)
			if ra != rb {
				return ra > rb
			}
		}
		if a.Process != b.Process {
			return a.Process < b.Process
		}
		if a.LocalPort != b.LocalPort {
			return a.LocalPort < b.LocalPort
		}
		return a.RemotePort < b.RemotePort
	})
}

func sockRTT(s conns.Socket) uint32 {
	if s.Info == nil {
		return 0
	}
	return s.Info.RTT
}

func (m *ConnsModel) View() string { return clampFrame(m.render(), m.width, m.height) }

func (m *ConnsModel) render() string {
	if m.showHelp {
		return m.connsHelp()
	}
	var b strings.Builder
	b.WriteString(m.connsHeader())
	b.WriteString("\n\n")
	b.WriteString(m.connsFlags())
	b.WriteString("\n\n")

	if m.report == nil {
		if m.err != nil {
			b.WriteString(cRed.Render("error: " + m.err.Error()))
		} else {
			b.WriteString(cDim.Render("  collecting…"))
		}
		b.WriteString("\n\n")
		b.WriteString(m.connsFooter())
		return b.String()
	}

	if m.byApp {
		b.WriteString(m.appsTable())
		b.WriteString(m.connsPressure())
		b.WriteString(m.connsFooter())
		return b.String()
	}
	b.WriteString(m.connsTable())
	b.WriteString(m.connsInspect())
	b.WriteString(m.connsPressure())
	b.WriteString(m.connsFooter())
	return b.String()
}

func (m *ConnsModel) connsHeader() string {
	host := "this host"
	if m.report != nil && m.report.Host != "" {
		host = m.report.Host
	}
	title := cTitle.Render("narc") + cDim.Render(" · conns · ") + cCyan.Render(host)

	var status string
	switch {
	case m.err != nil:
		status = cRed.Render("error")
	case m.paused:
		status = cYellow.Render("paused")
	case m.collecting:
		status = cYellow.Render("refreshing…")
	default:
		status = cGreen.Render("live " + m.interval.String())
	}

	line := title + "   " + status
	if !m.lastUpdate.IsZero() {
		line += "   " + cDim.Render(fmt.Sprintf("updated %s ago",
			time.Since(m.lastUpdate).Truncate(100*time.Millisecond)))
	}
	return line
}

func (m *ConnsModel) connsFlags() string {
	if m.err != nil {
		return cRed.Render("⚠ " + m.err.Error())
	}
	if m.report == nil {
		return cDim.Render("…")
	}
	counts := fmt.Sprintf("%d sockets", len(m.report.Sockets))
	flagged := m.flaggedCount()
	if n := len(m.report.Pressure); n > 0 {
		counts += fmt.Sprintf(" · %d under pressure", n)
	}
	m.visibleSockets()              // settles hiddenTW for this frame
	if m.hiddenTW > 0 && !m.byApp { // the apps view counts TIME_WAIT in
		counts += fmt.Sprintf(" · %d TIME_WAIT not listed (t)", m.hiddenTW)
	}
	countStr := cDim.Render(counts)

	if len(m.report.Flags) == 0 {
		// No report-level red flag is not "nothing wrong": a single socket
		// can still carry one (a zero window, a stuck queue). Saying "no red
		// flags" beside "2 flagged" contradicted itself.
		if flagged > 0 {
			return cYellow.Render("⚠ "+words.Count(flagged, "socket")+" flagged") + cDim.Render(" (a shows only those)") + "   " + countStr
		}
		return cGreen.Render("✓ no red flags") + "   " + countStr
	}
	if flagged > 0 {
		countStr = cDim.Render(counts + fmt.Sprintf(" · %d flagged", flagged))
	}
	// Report-level flags are full sentences; stack them so they stay readable.
	var b strings.Builder
	b.WriteString(countStr + "\n")
	for _, f := range m.report.Flags {
		b.WriteString(cRed.Render("⚠ " + f))
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// Columns of the socket table, by index.
const (
	ccProto = iota
	ccLocal
	ccRemote
	ccState
	ccPID
	ccProc
	ccRTT
	ccRetr
	ccRxq
	ccTxq
	ccFlags
)

// connsLayout sizes the columns for this terminal. FLAGS is sized first and is
// never given up: at 80 columns the fixed layout this replaces put it — along
// with both queue columns — off the right-hand edge, so the header could say
// "1 flagged" with no way to see which socket or why.
func (m *ConnsModel) connsLayout(socks []conns.Socket) []col {
	flagsW := len("FLAGS")
	for _, s := range socks {
		if w := len(strings.Join(s.Flags, ",")); w > flagsW {
			flagsW = w
		}
	}
	cols := []col{
		ccProto: {"PROTO", wCProto}, ccLocal: {"LOCAL", wCLocal}, ccRemote: {"REMOTE", wCRemote},
		ccState: {"STATE", wCState}, ccPID: {"PID", wCPID}, ccProc: {"PROCESS", wCProc},
		ccRTT: {"RTT", 8}, ccRetr: {"RETR", 5}, ccRxq: {"RXQ", wCRxq}, ccTxq: {"TXQ", wCTxq},
		ccFlags: {"FLAGS", flagsW},
	}
	if m.width <= 0 {
		return cols
	}
	avail := m.width - 1
	// Given up in this order: the protocol (the brackets already say v6), the
	// local address down to its port — it is this machine either way — then the
	// counters, and only last any width on who and where.
	cols = fitColumns(cols, avail, []struct{ col, w int }{
		{ccProto, 0}, {ccLocal, 7}, {ccRetr, 0}, {ccTxq, 0}, {ccRxq, 0}, {ccRTT, 0},
		{ccProc, 10}, {ccRemote, 18}, {ccPID, 0}, {ccProc, 8}, {ccState, 11}, {ccRemote, 14},
	})
	// Spare room goes to the remote address, so an IPv6 peer keeps its port.
	used := 0
	for _, c := range cols {
		if c.w > 0 {
			used += c.w + 1
		}
	}
	if spare := avail - (used - 1); spare > 0 {
		if spare > 26 {
			spare = 26
		}
		cols[ccRemote].w += spare
	}
	return cols
}

// pageRows is how many socket rows fit under the header and above everything
// drawn below the table.
func (m *ConnsModel) pageRows() int {
	n := m.height - 8 - m.flagsHeight() - m.pressureHeight() - m.inspectHeight()
	if n < 3 {
		n = 3
	}
	return n
}

func (m *ConnsModel) connsTable() string {
	socks := m.visibleSockets()
	cols := m.connsLayout(socks)

	heads := make([]string, len(cols))
	for i, c := range cols {
		heads[i] = pad(c.title, c.w)
	}
	var b strings.Builder
	b.WriteString(cHead.Render(joinCols(cols, heads)))
	b.WriteString("\n")

	if len(socks) == 0 {
		switch {
		case m.filter != "":
			b.WriteString(cDim.Render("  nothing matches the filter — esc clears it"))
		case m.flaggedOnly:
			b.WriteString(cGreen.Render("  no flagged sockets") + cDim.Render("  (press a to show all)"))
		case m.hiddenTW > 0:
			b.WriteString(cDim.Render("  only TIME_WAIT sockets — press t to list them"))
		default:
			b.WriteString(cDim.Render("  no sockets"))
		}
		b.WriteString("\n")
		return b.String()
	}

	start, end := m.cur.window(len(socks), m.pageRows())
	for vi := start; vi < end; vi++ {
		line := m.connsRow(socks[vi], cols)
		if vi == m.cur.sel {
			line = highlight(line, m.width-1)
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	if hidden := len(socks) - (end - start); hidden > 0 {
		b.WriteString(cDim.Render(fmt.Sprintf("  %d–%d of %d", start+1, end, len(socks))))
		b.WriteString("\n")
	}
	return b.String()
}

func (m *ConnsModel) connsRow(s conns.Socket, cols []col) string {
	var flags []string
	for _, f := range s.Flags {
		flags = append(flags, colorConnFlag(f))
	}
	local := fitHostPort(s.LocalAddr, s.LocalPort, cols[ccLocal].w)
	if cols[ccLocal].w < 16 {
		local = ":" + strconv.Itoa(s.LocalPort)
	}
	rtt, retr := "—", "—"
	if s.Info != nil {
		if s.Info.RTT > 0 {
			rtt = (time.Duration(s.Info.RTT) * time.Microsecond).Round(10 * time.Microsecond).String()
		}
		retr = strconv.Itoa(int(s.Info.TotalRetrans))
		if s.Info.Retransmits > 0 {
			retr = cRed.Render(pad(retr, cols[ccRetr].w))
		}
	}
	return joinCols(cols, []string{
		ccProto:  pad(s.Proto, cols[ccProto].w),
		ccLocal:  pad(local, cols[ccLocal].w),
		ccRemote: pad(fitHostPort(s.RemoteAddr, s.RemotePort, cols[ccRemote].w), cols[ccRemote].w),
		ccState:  colorState(s.State),
		ccPID:    pad(pidStr(s.PID), cols[ccPID].w),
		ccProc:   pad(dashE(s.Process), cols[ccProc].w),
		ccRTT:    pad(rtt, cols[ccRTT].w),
		ccRetr:   pad(retr, cols[ccRetr].w),
		ccRxq:    pad(strconv.Itoa(s.RxQueue), cols[ccRxq].w),
		ccTxq:    pad(strconv.Itoa(s.TxQueue), cols[ccTxq].w),
		ccFlags:  strings.Join(flags, ","),
	})
}

// connsInspect is the selected socket in full: everything the row had no room
// for, and the kernel's own view of the connection. That view — smoothed RTT,
// retransmissions, how long the peer has been silent — is what narc's dead-peer
// flag is computed from, and until now it was collected for every connection
// and shown for none.
func (m *ConnsModel) connsInspect() string {
	if !m.inspecting {
		return ""
	}
	s, ok := m.selectedSocket()
	if !ok {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n" + cHead.Render("SOCKET ") +
		cCyan.Render(hostPortStr(s.LocalAddr, s.LocalPort)+" → "+hostPortStr(s.RemoteAddr, s.RemotePort)) + "\n")

	owner := "no owning process (closed, or another user's — run as root to attribute)"
	if slices.Contains(s.Flags, "not-accepted") {
		owner = "no owning process: the service has not accepted it"
	}
	if s.PID != 0 {
		owner = fmt.Sprintf("%s  pid %d  uid %d", dashE(s.Process), s.PID, s.UID)
		if s.Unit != "" {
			owner += "  unit " + s.Unit
		}
	}
	b.WriteString("  " + owner + "\n")
	b.WriteString(fmt.Sprintf("  %s  %s  unread %d B  unacked-by-peer %d B\n", s.Proto, s.State, s.RxQueue, s.TxQueue))

	if i := s.Info; i != nil {
		us := func(v uint32) string {
			return (time.Duration(v) * time.Microsecond).Round(10 * time.Microsecond).String()
		}
		ms := func(v uint32) string { return (time.Duration(v) * time.Millisecond).Round(time.Millisecond).String() }
		b.WriteString(fmt.Sprintf("  rtt %s  rto %s  retransmits now %d · ever %d\n",
			us(i.RTT), us(i.RTO), i.Retransmits, i.TotalRetrans))
		b.WriteString(fmt.Sprintf("  unacked segments %d  backoff %d  last ack %s ago\n",
			i.Unacked, i.Backoff, ms(i.LastAckRecv)))
		b.WriteString(fmt.Sprintf("  last sent %s ago  last received %s ago\n",
			ms(i.LastDataSent), ms(i.LastDataRecv)))
	} else {
		b.WriteString(cDim.Render("  no kernel tcp_info for this socket (not TCP, or read from /proc)") + "\n")
		b.WriteString("\n\n")
	}
	if len(s.Flags) > 0 {
		line := "  " + cRed.Render(strings.Join(s.Flags, ","))
		if s.Remedy != "" {
			line += cDim.Render("  → " + s.Remedy)
		}
		b.WriteString(line + "\n")
	} else {
		b.WriteString(cDim.Render("  not flagged") + "\n")
	}
	return b.String()
}

// inspectHeight is the vertical space connsInspect occupies.
func (m *ConnsModel) inspectHeight() int {
	if !m.inspecting {
		return 0
	}
	return 8
}

func (m *ConnsModel) connsHelp() string {
	rows := [][2]string{
		{"↑ ↓  j k", "move"},
		{"PgUp PgDn", "move a page (ctrl+u / ctrl+d: half)"},
		{"g G", "first / last row"},
		{"enter", "inspect: owner, queues, kernel tcp_info"},
		{"v", "by app: one row per program, socket count over time"},
		{"a", "flagged sockets only / all"},
		{"t", "list TIME_WAIT sockets / count them"},
		{"s", "sort: process → state → remote → rtt"},
		{"/", "filter: process, address, port, state"},
		{"p", "pause / resume refreshing"},
		{"r", "refresh now"},
		{"esc", "close the inspector / clear the filter"},
		{"q", "quit"},
	}
	var b strings.Builder
	b.WriteString(cTitle.Render("narc") + cDim.Render(" · conns · keys") + "\n\n")
	for _, r := range rows {
		b.WriteString("  " + cCyan.Render(pad(r[0], 16)) + r[1] + "\n")
	}
	b.WriteString("\n" + cDim.Render("flagged sockets always sort first · narc only reports") + "\n")
	b.WriteString("\n" + cDim.Render("any key to go back"))
	return b.String()
}

// colorState tints a TCP state by how much it should worry you.
func colorState(state string) string {
	st := pad(state, wCState)
	switch state {
	case "ESTABLISHED", "ESTAB":
		return cGreen.Render(st)
	case "CLOSE_WAIT":
		return cRed.Render(st)
	case "SYN_SENT", "SYN_RECV", "NEW_SYN_RECV":
		return cOrange.Render(st)
	case "TIME_WAIT", "FIN_WAIT1", "FIN_WAIT2", "CLOSING", "LAST_ACK":
		return cYellow.Render(st)
	case "LISTEN":
		return cCyan.Render(st)
	default:
		return cDim.Render(st)
	}
}

// colorConnFlag tints a per-socket flag by severity.
func colorConnFlag(f string) string {
	switch f {
	case "close-wait", "not-accepted":
		return cRed.Render(f)
	case "syn-sent":
		return cOrange.Render(f)
	default:
		return cYellow.Render(f)
	}
}

// connsPressure renders the per-process pressure section with remediation.
func (m *ConnsModel) connsPressure() string {
	if m.report == nil || len(m.report.Pressure) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n" + cRed.Render("processes under pressure:") + "\n")
	for _, p := range m.report.Pressure {
		b.WriteString(fmt.Sprintf("  %s(%d)  %d sockets  [%s]\n",
			dashE(p.Process), p.PID, p.Total, strings.Join(p.Flags, ",")))
		if p.Remedy != "" {
			b.WriteString(cDim.Render("    → "+p.Remedy) + "\n")
		}
	}
	return b.String()
}

// flagsHeight estimates the vertical space the report-flag block occupies.
func (m *ConnsModel) flagsHeight() int {
	if m.report == nil || len(m.report.Flags) == 0 {
		return 0
	}
	return len(m.report.Flags) // extra lines beyond the single count line
}

// pressureHeight estimates the vertical space the pressure section occupies.
func (m *ConnsModel) pressureHeight() int {
	if m.report == nil || len(m.report.Pressure) == 0 {
		return 0
	}
	return 1 + len(m.report.Pressure)*2
}

func (m *ConnsModel) connsFooter() string {
	if m.filtering {
		return "\n" + cYellow.Render("filter: ") + m.filter + cDim.Render("▏  enter keeps it · esc clears it")
	}
	allLabel := "a flagged-only"
	if m.flaggedOnly {
		allLabel = "a all"
	}
	pauseLabel := "p pause"
	if m.paused {
		pauseLabel = "p resume"
	}
	note := ""
	if m.filter != "" {
		note = cYellow.Render("filter='"+m.filter+"'") + "  "
	}
	if m.byApp {
		keys := []string{"enter its sockets", "v sockets", pauseLabel, "? help", "q quit"}
		return "\n" + cDim.Render(fitHints(keys, m.width-1))
	}
	keys := []string{"enter inspect", "v by app", allLabel, "/ filter", "s sort:" + m.sortBy.String(), "t time-wait", pauseLabel, "? help", "q quit"}
	return "\n" + note + cDim.Render(fitHints(keys, m.width-1-ansi.StringWidth(note)))
}

// ---- small local helpers --------------------------------------------------

// fitHostPort is hostPortStr cut to w cells from the middle of the address
// rather than the end, so what survives is the start of the address and the
// whole port. Cut from the end, a long IPv6 peer lost exactly the part that
// says which service it is.
func fitHostPort(ip string, port, w int) string {
	full := hostPortStr(ip, port)
	if len(full) <= w || port == 0 || w < 12 {
		return full
	}
	tail := ":" + strconv.Itoa(port)
	open := ""
	if strings.Contains(ip, ":") {
		open, tail = "[", "]"+tail
	}
	keep := w - len(open) - len(tail) - 1 // 1 for the ellipsis
	if keep < 4 {
		return full // too narrow to be worth it; pad truncates the usual way
	}
	return open + ip[:keep] + "…" + tail
}

func hostPortStr(ip string, port int) string {
	if ip == "" && port == 0 {
		return "—"
	}
	if port == 0 {
		return ip
	}
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

func pidStr(pid int) string {
	if pid == 0 {
		return "—"
	}
	return strconv.Itoa(pid)
}
