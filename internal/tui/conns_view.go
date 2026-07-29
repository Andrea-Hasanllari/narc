package tui

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"narc/internal/conns"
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

// sortSockets orders sockets so flagged ones lead, then groups by process and
// local port — the anomalies are what you came to see.
func sortSockets(s []conns.Socket) {
	sort.SliceStable(s, func(i, j int) bool {
		fi, fj := len(s[i].Flags) > 0, len(s[j].Flags) > 0
		if fi != fj {
			return fi
		}
		if s[i].Process != s[j].Process {
			return s[i].Process < s[j].Process
		}
		return s[i].LocalPort < s[j].LocalPort
	})
}

func (m *ConnsModel) View() string {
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

	b.WriteString(m.connsTable())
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
	if n := m.flaggedCount(); n > 0 {
		counts += fmt.Sprintf(" · %d flagged", n)
	}
	if n := len(m.report.Pressure); n > 0 {
		counts += fmt.Sprintf(" · %d under pressure", n)
	}
	countStr := cDim.Render(counts)

	if len(m.report.Flags) == 0 {
		return cGreen.Render("✓ no red flags") + "   " + countStr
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

func (m *ConnsModel) connsTable() string {
	head := strings.Join([]string{
		pad("PROTO", wCProto), pad("LOCAL", wCLocal), pad("REMOTE", wCRemote),
		pad("STATE", wCState), pad("PID", wCPID), pad("PROCESS", wCProc),
		pad("RXQ", wCRxq), pad("TXQ", wCTxq), "FLAGS",
	}, " ")

	socks := m.visibleSockets()
	var b strings.Builder
	b.WriteString(cHead.Render(head))
	b.WriteString("\n")

	if len(socks) == 0 {
		if m.flaggedOnly {
			b.WriteString(cGreen.Render("  no flagged sockets") + cDim.Render("  (press a to show all)"))
		} else {
			b.WriteString(cDim.Render("  no sockets"))
		}
		b.WriteString("\n")
		return b.String()
	}

	// Leave room for header, flag block, footer and the pressure section.
	maxRows := m.height - 8 - m.flagsHeight() - m.pressureHeight()
	if maxRows < 3 {
		maxRows = 3
	}
	start := 0
	if m.selected >= maxRows {
		start = m.selected - maxRows + 1
	}
	end := start + maxRows
	if end > len(socks) {
		end = len(socks)
	}

	for vi := start; vi < end; vi++ {
		line := m.connsRow(socks[vi])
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
	if end < len(socks) {
		b.WriteString(cDim.Render(fmt.Sprintf("  … %d more", len(socks)-end)))
		b.WriteString("\n")
	}
	return b.String()
}

func (m *ConnsModel) connsRow(s conns.Socket) string {
	var flags []string
	for _, f := range s.Flags {
		flags = append(flags, colorConnFlag(f))
	}
	return strings.Join([]string{
		pad(s.Proto, wCProto),
		pad(hostPortStr(s.LocalAddr, s.LocalPort), wCLocal),
		pad(hostPortStr(s.RemoteAddr, s.RemotePort), wCRemote),
		colorState(s.State),
		pad(pidStr(s.PID), wCPID),
		pad(dashE(s.Process), wCProc),
		pad(strconv.Itoa(s.RxQueue), wCRxq),
		pad(strconv.Itoa(s.TxQueue), wCTxq),
		strings.Join(flags, ","),
	}, " ")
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
	case "close-wait":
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
	allLabel := "a flagged-only"
	if m.flaggedOnly {
		allLabel = "a all"
	}
	pauseLabel := "p pause"
	if m.paused {
		pauseLabel = "p resume"
	}
	keys := []string{"q quit", allLabel, pauseLabel, "r refresh", "↑↓ scroll"}
	return "\n" + cDim.Render(strings.Join(keys, "   "))
}

// ---- small local helpers --------------------------------------------------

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
