package tui

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
)

// The apps view of the conns panel: one row per program, however many pids
// it runs as, with its socket count over time. A process that opens a
// connection per request and never closes it is a line that only climbs —
// visible here long before it is a red flag in the table.

const appHistCap = 240

// noteApps records each app's socket count for this refresh. An app that has
// gone is recorded as 0, and forgotten once it has been gone a minute's worth
// of refreshes, so the view does not fill with programs long since closed.
func (m *ConnsModel) noteApps(r *conns.Report) {
	if m.appHist == nil {
		m.appHist = map[string][]int{}
	}
	m.apps = conns.ByApp(r.Sockets)
	seen := map[string]bool{}
	for _, a := range m.apps {
		seen[a.Name] = true
		m.appHist[a.Name] = capInts(append(m.appHist[a.Name], a.Total))
	}
	for name, h := range m.appHist {
		if seen[name] {
			continue
		}
		h = capInts(append(h, 0))
		if goneFor(h) >= 30 {
			delete(m.appHist, name)
			continue
		}
		m.appHist[name] = h
	}
	if m.appSel != "" {
		for i, a := range m.apps {
			if a.Name == m.appSel {
				m.appCur.seek(i, len(m.apps))
				return
			}
		}
	}
	m.appCur.clamp(len(m.apps))
}

func capInts(h []int) []int {
	if len(h) > appHistCap {
		return h[len(h)-appHistCap:]
	}
	return h
}

func goneFor(h []int) int {
	n := 0
	for i := len(h) - 1; i >= 0 && h[i] == 0; i-- {
		n++
	}
	return n
}

// appsKey handles a key in the apps view; false means it was not one.
func (m *ConnsModel) appsKey(key string) bool {
	switch key {
	case "enter":
		// Into that app's sockets: the filter matches the process name.
		if m.appCur.sel < len(m.apps) && m.apps[m.appCur.sel].Name != "" {
			m.filter = m.apps[m.appCur.sel].Name
			m.byApp = false
			m.invalidateVisible()
			m.reseek()
		}
		return true
	}
	if m.appCur.key(key, len(m.apps), m.pageRows()) {
		if m.appCur.sel < len(m.apps) {
			m.appSel = m.apps[m.appCur.sel].Name
		}
		return true
	}
	return false
}

func (m *ConnsModel) appsTable() string {
	nameW, pidW, sockW, stateW, flagW := 16, 13, 7, 34, 7
	if m.width < 100 {
		stateW = 22
	}
	histW := m.width - 2 - nameW - pidW - sockW - stateW - flagW - 6
	var b strings.Builder
	head := "  " + pad("APP", nameW) + " " + pad("PIDS", pidW) + " " + pad("SOCKETS", sockW) + " " +
		pad("STATES", stateW) + " " + pad("FLAGGED", flagW)
	if histW >= 8 {
		head += " HISTORY"
	}
	b.WriteString(cHead.Render(head) + "\n")
	if len(m.apps) == 0 {
		b.WriteString(cDim.Render("  no sockets") + "\n")
		return b.String()
	}
	start, end := m.appCur.window(len(m.apps), m.pageRows())
	for i := start; i < end; i++ {
		a := m.apps[i]
		name := a.Name
		if name == "" {
			name = cDim.Render("(no owner)")
		}
		flag := ""
		if a.Flagged > 0 {
			flag = cRed.Render(strconv.Itoa(a.Flagged))
		}
		row := "  " + pad(name, nameW) + " " + pad(pidsShort(a.PIDs, pidW), pidW) + " " +
			pad(strconv.Itoa(a.Total), sockW) + " " + pad(statesShort(a.States), stateW) + " " + pad(flag, flagW)
		if histW >= 8 {
			row += " " + countSpark(m.appHist[a.Name], histW)
		}
		if i == m.appCur.sel {
			row = highlight(row, m.width-1)
		}
		b.WriteString(row + "\n")
	}
	if hidden := len(m.apps) - (end - start); hidden > 0 {
		b.WriteString(cDim.Render(fmt.Sprintf("  %d–%d of %d", start+1, end, len(m.apps))) + "\n")
	}
	return b.String()
}

func pidsShort(pids []int, w int) string {
	if len(pids) == 0 {
		return "—"
	}
	out := ""
	for i, p := range pids {
		next := strconv.Itoa(p)
		if out != "" {
			next = "," + next
		}
		more := fmt.Sprintf(" +%d", len(pids)-i)
		if len(out)+len(next) > w || (i < len(pids)-1 && len(out)+len(next)+len(more)-1 > w) {
			return out + fmt.Sprintf(" +%d", len(pids)-i)
		}
		out += next
	}
	return out
}

var stateAbbrev = map[string]string{
	"ESTABLISHED": "EST", "TIME_WAIT": "TW", "CLOSE_WAIT": "CW", "SYN_SENT": "SYN",
	"SYN_RECV": "SYNR", "FIN_WAIT1": "FW1", "FIN_WAIT2": "FW2", "LISTEN": "LSN",
	"LAST_ACK": "LACK", "CLOSING": "CLG", "UNCONN": "UDP",
}

func statesShort(st map[string]int) string {
	type kv struct {
		k string
		n int
	}
	var l []kv
	for k, n := range st {
		l = append(l, kv{k, n})
	}
	sort.Slice(l, func(i, j int) bool {
		if l[i].n != l[j].n {
			return l[i].n > l[j].n
		}
		return l[i].k < l[j].k
	})
	parts := make([]string, 0, len(l))
	for _, e := range l {
		k := e.k
		if a, ok := stateAbbrev[k]; ok {
			k = a
		}
		parts = append(parts, fmt.Sprintf("%s %d", k, e.n))
	}
	return strings.Join(parts, " · ")
}

var sparkRunes = []rune("▁▂▃▄▅▆▇█")

// countSpark draws the last w counts, scaled to the largest among them. A
// zero is a blank, so an app that comes and goes reads as gaps.
func countSpark(h []int, w int) string {
	if len(h) > w {
		h = h[len(h)-w:]
	}
	max := 0
	for _, v := range h {
		if v > max {
			max = v
		}
	}
	var b strings.Builder
	for _, v := range h {
		switch {
		case v == 0:
			b.WriteRune(' ')
		case v == max:
			// A steady count is drawn at full height whatever it is, so one
			// socket and forty look alike when neither is moving.
			b.WriteRune(sparkRunes[len(sparkRunes)-1])
		default:
			b.WriteRune(sparkRunes[(v-1)*(len(sparkRunes)-1)/(max-1)])
		}
	}
	return cCyan.Render(b.String())
}
