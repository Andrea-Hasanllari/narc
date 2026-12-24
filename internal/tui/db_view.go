package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/db"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// db panel columns
const (
	dcPID = iota
	dcUser
	dcDB
	dcState
	dcXact
	dcQuery
	dcWait
	dcFlags
	dcSQL
)

// dbLayout sizes the columns for this terminal. FLAGS and SQL say what is wrong
// and which statement to look at, so they are sized first and never given up: a
// fixed layout put both off the right-hand edge at 80 columns (F75).
func (m *DBModel) dbLayout(sessions []db.Session) []col {
	flagsW := len("FLAGS")
	for _, s := range sessions {
		flagsW = max(flagsW, len(strings.Join(s.Flags, ",")))
	}
	cols := []col{
		dcPID: {"PID", 7}, dcUser: {"USER", 10}, dcDB: {"DB", 12}, dcState: {"STATE", 20},
		dcXact: {"XACT", 8}, dcQuery: {"QUERY", 8}, dcWait: {"WAIT", 18}, dcFlags: {"FLAGS", flagsW}, dcSQL: {"SQL", 40},
	}
	if m.width <= 0 {
		return cols
	}
	avail := m.width - 1
	// Given up in this order: what FLAGS already says, then where, then who.
	cols = fitColumns(cols, avail, []struct{ col, w int }{
		{dcDB, 8}, {dcUser, 8}, {dcState, 12}, {dcSQL, 30}, {dcWait, 0}, {dcDB, 0}, {dcSQL, 24},
		{dcUser, 0}, {dcState, 0}, {dcQuery, 0}, {dcSQL, 12},
	})
	used := 0
	for _, c := range cols {
		if c.w > 0 {
			used += c.w + 1
		}
	}
	cols[dcSQL].w += max(avail-(used-1), 0)
	return cols
}

func (m *DBModel) View() string { return clampFrame(m.render(), m.width, m.height) }

func (m *DBModel) render() string {
	var b strings.Builder
	b.WriteString(m.dbHeader())
	b.WriteString("\n\n")
	b.WriteString(m.dbFlagLine())
	b.WriteString("\n\n")

	if m.report == nil {
		if m.err != nil {
			b.WriteString(cRed.Render("connection error: " + m.err.Error()))
		} else {
			b.WriteString(cDim.Render("  collecting…"))
		}
		b.WriteString("\n\n")
		b.WriteString(m.dbFooter())
		return b.String()
	}

	b.WriteString(m.dbSessions())
	b.WriteString("\n")
	b.WriteString(m.dbExtras())
	b.WriteString(m.dbFooter())
	return b.String()
}

func (m *DBModel) dbHeader() string {
	server, version := "connecting…", ""
	if m.report != nil {
		if m.report.Server != "" {
			server = m.report.Server
		}
		version = m.report.Version
	}
	title := cTitle.Render("narc") + cDim.Render(" · db ") +
		cCyan.Render(string(m.engine)) + cDim.Render(" · ") + cCyan.Render(server)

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

	age := ""
	if !m.lastUpdate.IsZero() {
		age = cDim.Render(fmt.Sprintf("updated %s ago", time.Since(m.lastUpdate).Truncate(100*time.Millisecond)))
	}

	line := title + "   " + status
	if age != "" {
		line += "   " + age
	}
	if version != "" {
		line += "\n" + cDim.Render(version)
		if m.report != nil && m.report.Uptime > 0 {
			line += cDim.Render("  ·  up " + fmtDur(m.report.Uptime))
		}
	}
	return line
}

func (m *DBModel) dbFlagLine() string {
	if m.err != nil {
		return cRed.Render("⚠ " + m.err.Error())
	}
	if m.report == nil {
		return cDim.Render("…")
	}
	counts := fmt.Sprintf("%d sessions", len(m.report.Sessions))
	if n := len(m.report.Blocking); n > 0 {
		counts += fmt.Sprintf(" · %d blocking", n)
	}
	if n := m.report.MomentaryWaits; n > 0 {
		counts += " · " + words.Count(n, "brief lock wait")
	}
	if n := len(m.report.Prepared); n > 0 {
		counts += fmt.Sprintf(" · %d prepared", n)
	}
	if n := len(m.report.Replicas); n > 0 {
		counts += fmt.Sprintf(" · %d replicas", n)
	}
	countStr := cDim.Render(counts)

	if n := len(m.report.NotChecked); n > 0 {
		countStr += cYellow.Render(fmt.Sprintf(" · %d not checked", n))
	}
	if len(m.report.Flags) == 0 && m.report.Blind() {
		return cYellow.Render("? no verdict: other users' sessions are hidden") + "   " + countStr
	}
	if len(m.report.Flags) == 0 {
		return cGreen.Render("✓ no red flags") + "   " + countStr
	}
	return cRed.Render("⚠ "+strings.Join(m.report.Flags, "  ·  ")) + "   " + countStr
}

func (m *DBModel) dbSessions() string {
	sessions := m.visibleSessions()
	cols := m.dbLayout(sessions)
	heads := make([]string, len(cols))
	for i, c := range cols {
		heads[i] = pad(c.title, c.w)
	}
	head := joinCols(cols, heads)

	var b strings.Builder
	b.WriteString(cHead.Render(head))
	b.WriteString("\n")

	if len(sessions) == 0 {
		if m.report != nil && m.report.Blind() {
			b.WriteString(cDim.Render("  none this user may see is flagged"))
		} else if m.showAll {
			b.WriteString(cDim.Render("  no sessions"))
		} else {
			b.WriteString(cGreen.Render("  no flagged sessions") + cDim.Render("  (press a to show all)"))
		}
		return b.String()
	}

	start, end := m.cur.window(len(sessions), m.pageRows())
	for vi := start; vi < end; vi++ {
		line := m.dbSessionRow(cols, sessions[vi])
		if vi == m.cur.sel {
			line = highlight(line, m.width-1)
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	if hidden := len(sessions) - (end - start); hidden > 0 {
		b.WriteString(cDim.Render(fmt.Sprintf("  %d–%d of %d", start+1, end, len(sessions))))
		b.WriteString("\n")
	}
	return b.String()
}

func (m *DBModel) dbSessionRow(cols []col, s db.Session) string {
	state := pad(s.State, cols[dcState].w)
	switch s.State {
	case "active":
		state = cGreen.Render(state)
	case "idle in transaction":
		state = cYellow.Render(state)
	case "idle in transaction (aborted)":
		state = cRed.Render(state)
	default:
		state = cDim.Render(state)
	}

	var flags []string
	for _, f := range s.Flags {
		flags = append(flags, colorFlag(f))
	}

	return joinCols(cols, []string{
		dcPID:   pad(fmt.Sprintf("%d", s.PID), cols[dcPID].w),
		dcUser:  pad(dashE(s.User), cols[dcUser].w),
		dcDB:    pad(dashE(s.DB), cols[dcDB].w),
		dcState: state,
		dcXact:  pad(fmtDur(s.XactAge), cols[dcXact].w),
		dcQuery: pad(fmtDur(s.QueryAge), cols[dcQuery].w),
		dcWait:  pad(dashE(s.Wait), cols[dcWait].w),
		dcFlags: pad(strings.Join(flags, ","), cols[dcFlags].w),
		dcSQL:   pad(dashE(s.Query), cols[dcSQL].w),
	})
}

// colorFlag tints a per-session flag by severity.
func colorFlag(f string) string {
	switch f {
	case "blocked", "idle-in-txn-aborted":
		return cRed.Render(f)
	case "long-query":
		return cOrange.Render(f)
	case "idle-in-txn":
		return cYellow.Render(f)
	default:
		return cYellow.Render(f)
	}
}

// dbExtras renders the blocking / prepared / replica sections below the table.
func (m *DBModel) dbExtras() string {
	if m.report == nil {
		return ""
	}
	var b strings.Builder
	if len(m.report.Blocking) > 0 {
		b.WriteString("\n" + cRed.Render("blocking chains:") + "\n")
		for _, bl := range m.report.Blocking {
			// Name the blocker's kind whenever it isn't an ordinary session (⑱).
			// "12345 blocks 678" with an empty holder line reads as narc failing;
			// "(autovacuum worker)" is the answer, and a different remedy.
			who := cRed.Render(fmt.Sprintf("%d", bl.BlockerPID))
			if bl.BlockerType != "" && bl.BlockerType != "client backend" {
				who += cDim.Render(" (" + bl.BlockerType + ")")
			}
			b.WriteString(fmt.Sprintf("  %s blocks %s\n",
				who, cYellow.Render(fmt.Sprintf("%d", bl.BlockedPID))))
			b.WriteString(cDim.Render("    holder: ") + dashE(bl.Blocker) + "\n")
			b.WriteString(cDim.Render("    waiter: ") + dashE(bl.Blocked) + "\n")
		}
	}
	if len(m.report.NotChecked) > 0 {
		b.WriteString("\n" + cYellow.Render("not checked:") + "\n")
		for _, g := range m.report.NotChecked {
			b.WriteString(m.gapLines(g))
		}
	}
	if len(m.report.Prepared) > 0 {
		b.WriteString("\n" + cOrange.Render("prepared / 2PC transactions:") + "\n")
		for _, x := range m.report.Prepared {
			b.WriteString(fmt.Sprintf("  %s  owner=%s db=%s  age=%s\n",
				x.GID, dashE(x.Owner), dashE(x.DB), fmtDur(x.Age)))
		}
	}
	if len(m.report.Replicas) > 0 {
		b.WriteString("\n" + cCyan.Render("replication:") + "\n")
		for _, rep := range m.report.Replicas {
			behind := "—"
			if rep.LagBytesKnown {
				behind = bytesShort(rep.LagBytes)
			}
			b.WriteString(fmt.Sprintf("  %s [%s]  lag=%s / %s\n",
				dashE(rep.App), dashE(rep.State), behind, fmtDur(rep.LagTime)))
		}
	}
	if len(m.report.IdleSlots) > 0 {
		b.WriteString("\n" + cCyan.Render("replication slots with nothing connected:") + "\n")
		for _, s := range m.report.IdleSlots {
			b.WriteString(fmt.Sprintf("  %s [%s, %s]  keeps %s of WAL\n",
				s.Name, s.Type, dashE(s.WALStatus), bytesShort(s.KeepsWAL)))
		}
	}
	return b.String()
}

// gapLines wraps the fix and nothing else: it is there to be copied, and a
// GRANT that ends in "…" can't be.
func (m *DBModel) gapLines(g db.Gap) string {
	out := "  " + g.What + "\n" + cDim.Render("    why: ") + g.Why + "\n"
	if g.Fix == "" {
		return out
	}
	for i, l := range wrapText(g.Fix, max(m.width-10, 20)) {
		label := "         "
		if i == 0 {
			label = cDim.Render("    fix: ")
		}
		out += label + l + "\n"
	}
	return out
}

// extrasHeight estimates how many lines the extras sections occupy so the
// session window can leave room for them.
func (m *DBModel) extrasHeight() int {
	if m.report == nil {
		return 0
	}
	h := 0
	if n := len(m.report.Blocking); n > 0 {
		h += 1 + n*3
	}
	if n := len(m.report.NotChecked); n > 0 {
		h++
		for _, g := range m.report.NotChecked {
			h += strings.Count(m.gapLines(g), "\n")
		}
	}
	if n := len(m.report.Prepared); n > 0 {
		h += 1 + n
	}
	if n := len(m.report.Replicas); n > 0 {
		h += 1 + n
	}
	if n := len(m.report.IdleSlots); n > 0 {
		h += 1 + n
	}
	return h
}

func (m *DBModel) dbFooter() string {
	allLabel := "a all"
	if m.showAll {
		allLabel = "a flagged-only"
	}
	pauseLabel := "p pause"
	if m.paused {
		pauseLabel = "p resume"
	}
	keys := []string{allLabel, pauseLabel, "r refresh", "↑↓ PgUp PgDn g G move", "q quit"}
	return cDim.Render(fitHints(keys, m.width-1))
}

// pageRows is how many session rows fit, reserving room for the header, flag
// line, footer and the extras sections.
func (m *DBModel) pageRows() int {
	n := m.height - 9 - m.extrasHeight()
	if n < 3 {
		n = 3
	}
	return n
}

// ---- small local helpers --------------------------------------------------

func fmtDur(d time.Duration) string {
	if d <= 0 {
		return "—"
	}
	if d < time.Minute {
		return d.Round(time.Millisecond).String()
	}
	if d < time.Hour {
		return d.Round(time.Second).String()
	}
	return d.Round(time.Minute).String()
}

func dashE(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func bytesShort(b int64) string {
	const u = 1024
	if b < u {
		return fmt.Sprintf("%dB", b)
	}
	div, exp := int64(u), 0
	for n := b / u; n >= u; n /= u {
		div *= u
		exp++
	}
	return fmt.Sprintf("%.1f%cB", float64(b)/float64(div), "KMGTPE"[exp])
}
