package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/hostdetail"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/snapshot"
)

// Frame tests: render each view at real terminal sizes and check what a person
// would see. Every defect these guard against was found by looking at a screen
// — a column off the edge, a highlight that vanished, a clock that kept
// running — and none of them could have been caught by a test that only
// inspected the model.

var sizes = []struct{ w, h int }{{80, 24}, {120, 40}, {60, 15}, {200, 50}}

// sweepModel is a finished sweep of n hosts with a spread of names, ports,
// flags and changes since the "previous" sweep.
func sweepModel(n int) *Model {
	m := &Model{cidr: "10.0.0.0/24", byIP: map[string]int{}, diff: map[string]snapshot.Change{}}
	for i := 1; i <= n; i++ {
		h := scan.Host{
			IP: fmt.Sprintf("10.0.0.%d", i), Alive: true, ICMP: i%4 != 0,
			RTT: time.Duration(i) * time.Millisecond, MAC: fmt.Sprintf("aa:bb:cc:dd:ee:%02x", i),
			Hostname: fmt.Sprintf("workstation-with-a-long-name-%d.corp.example", i), NameSrc: "dns",
			OpenPorts: []int{22, 80, 443, 3306, 5432, 8080}[:1+i%6],
		}
		if i%4 == 0 {
			h.Flags = []string{"no-icmp"}
		}
		m.byIP[h.IP] = len(m.hosts)
		m.hosts = append(m.hosts, h)
	}
	m.diff["10.0.0.2"] = snapshot.New
	m.diff["10.0.0.3"] = snapshot.Changed
	m.elapsed = 4500 * time.Millisecond
	m.start = time.Now().Add(-time.Hour)
	m.prev = &snapshot.Snapshot{}
	return m
}

func resize(m tea.Model, w, h int) { m.Update(tea.WindowSizeMsg{Width: w, Height: h}) }

func press(m tea.Model, keys ...string) {
	for _, k := range keys {
		switch k {
		case "down":
			m.Update(tea.KeyMsg{Type: tea.KeyDown})
		case "up":
			m.Update(tea.KeyMsg{Type: tea.KeyUp})
		case "enter":
			m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		case "esc":
			m.Update(tea.KeyMsg{Type: tea.KeyEsc})
		case "backspace":
			m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
		case "pgdown":
			m.Update(tea.KeyMsg{Type: tea.KeyPgDown})
		default:
			m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)})
		}
	}
}

// assertFits fails if any line of the frame is wider than the terminal, or the
// frame is taller than it. A line one cell too wide wraps, and one wrapped line
// pushes the header off the top of an alt-screen.
func assertFits(t *testing.T, frame string, w, h int) {
	t.Helper()
	lines := strings.Split(strings.TrimRight(frame, "\n"), "\n")
	if len(lines) > h {
		t.Errorf("%dx%d: frame is %d lines tall", w, h, len(lines))
	}
	for i, ln := range lines {
		if got := ansi.StringWidth(ln); got > w {
			t.Errorf("%dx%d: line %d is %d cells wide: %q", w, h, i+1, got, ansi.Strip(ln))
		}
	}
}

func TestSubnetFramesFitEveryTerminal(t *testing.T) {
	for _, sz := range sizes {
		m := sweepModel(60)
		resize(m, sz.w, sz.h)
		assertFits(t, m.View(), sz.w, sz.h)

		press(m, "pgdown", "pgdown")
		assertFits(t, m.View(), sz.w, sz.h)

		press(m, "?")
		assertFits(t, m.View(), sz.w, sz.h)
	}
}

// The reason to sweep a network twice is the last column. At 80 columns it used
// to start at cell 100.
func TestSubnetFlagsAreVisibleAt80Columns(t *testing.T) {
	m := sweepModel(8)
	resize(m, 80, 24)
	frame := ansi.Strip(m.View())
	for _, want := range []string{"NEW", "CHANGED", "no-icmp", "FLAGS"} {
		if !strings.Contains(frame, want) {
			t.Errorf("%q is not on an 80-column screen:\n%s", want, frame)
		}
	}
	// And the addresses the flags belong to are still there to read them against.
	if !strings.Contains(frame, "10.0.0.2 ") {
		t.Errorf("IP column lost:\n%s", frame)
	}
}

func TestSubnetHeaderClockStopsWhenTheSweepDoes(t *testing.T) {
	m := sweepModel(3) // finished an hour ago, took 4.5s
	resize(m, 120, 30)
	if head := ansi.Strip(m.header()); !strings.Contains(head, "in 4.5s") {
		t.Errorf("header does not report the sweep's own duration: %s", head)
	}
}

// Cursor on row 7, filter down to one row: there must still be a selected row,
// and it must be the one on screen.
func TestSelectionSurvivesFiltering(t *testing.T) {
	m := sweepModel(20)
	resize(m, 120, 30)
	press(m, "down", "down", "down", "down", "down", "down")
	press(m, "/", "name-17", "enter")

	rows := m.visibleRows()
	if len(rows) != 1 {
		t.Fatalf("filter matched %d rows, want 1", len(rows))
	}
	if m.cur.sel != 0 {
		t.Errorf("cursor at row %d of a 1-row list — nothing is highlighted", m.cur.sel)
	}
	if m.selIP != "10.0.0.17" {
		t.Errorf("cursor is following %s, want the only visible host", m.selIP)
	}
}

// The cursor follows the host, not the row number.
func TestCursorFollowsTheHostAcrossSortAndFilter(t *testing.T) {
	m := sweepModel(20)
	resize(m, 120, 30)
	press(m, "down", "down", "down", "down") // onto 10.0.0.5
	if m.selIP != "10.0.0.5" {
		t.Fatalf("selIP = %s after four downs", m.selIP)
	}
	for _, key := range []string{"s", "s", "s"} { // through every sort and back
		press(m, key)
		rows := m.visibleRows()
		if got := m.hosts[rows[m.cur.sel]].IP; got != "10.0.0.5" {
			t.Errorf("after sort %q the cursor is on %s", m.sortBy, got)
		}
	}
	// Filter it out of view and the cursor adopts a row that is there; clear
	// the filter and it is still on a real row.
	press(m, "/", "name-9", "enter")
	if n := len(m.visibleRows()); m.cur.sel >= n {
		t.Errorf("cursor at %d of %d", m.cur.sel, n)
	}
}

func TestRTTSortPutsSilentHostsLast(t *testing.T) {
	m := sweepModel(8) // hosts 4 and 8 do not answer ping
	m.sortBy = sortRTT
	rows := m.visibleRows()
	seenSilent := false
	for _, i := range rows {
		h := m.hosts[i]
		if !h.ICMP {
			seenSilent = true
		} else if seenSilent {
			t.Fatalf("%s answered ping but sorts after a host that did not", h.IP)
		}
	}
	if m.hosts[rows[0]].ICMP == false {
		t.Error("a host with no RTT sorts first, as if it were the fastest")
	}
}

func TestFilterBackspaceRemovesOneCharacter(t *testing.T) {
	m := sweepModel(3)
	press(m, "/", "größe")
	press(m, "backspace", "backspace")
	if m.filter != "grö" {
		t.Errorf("filter = %q after two backspaces, want %q", m.filter, "grö")
	}
}

func TestFilterMatchesPortsAndChanges(t *testing.T) {
	m := sweepModel(12)
	m.filter = "new"
	if rows := m.visibleRows(); len(rows) != 1 || m.hosts[rows[0]].IP != "10.0.0.2" {
		t.Errorf("filtering by NEW found %d rows", len(rows))
	}
	m.filter = "5432"
	if len(m.visibleRows()) == 0 {
		t.Error("filtering by a port number found nothing")
	}
}

// A rescan updates rows in place; when it ends, hosts that did not answer this
// time are dropped (and come back as GONE if the last snapshot had them).
func TestRescanKeepsRowsUntilItFinishes(t *testing.T) {
	m := sweepModel(5)
	m.noSnapshot = true
	m.prev = nil
	m.seen = map[string]bool{}
	m.scanning = true

	if n := len(m.visibleRows()); n != 5 {
		t.Fatalf("starting a rescan blanked the table: %d rows", n)
	}
	m.Update(hostMsg(scan.Host{IP: "10.0.0.1", Alive: true, ICMP: true}))
	m.Update(hostMsg(scan.Host{IP: "10.0.0.3", Alive: true, ICMP: true}))
	m.results = nil
	m.Update(scanDoneMsg{})
	if n := len(m.visibleRows()); n != 2 {
		t.Errorf("%d rows after a rescan that found 2 hosts", n)
	}
}

func TestDetailFramesFit(t *testing.T) {
	for _, sz := range sizes {
		m := sweepModel(3)
		resize(m, sz.w, sz.h)
		m.detailing, m.detailIP = true, "10.0.0.1"
		m.detailElapsed = 300 * time.Millisecond
		m.detailReport = &hostdetail.Report{NmapAvailable: true}
		m.detailHist = &hostHist{}
		for i := 0; i < 400; i++ {
			m.detailHist.add(scan.Sample{IP: "10.0.0.1", Up: i%50 != 0, RTT: 1234567 * time.Microsecond})
		}
		frame := m.View()
		for i, ln := range strings.Split(frame, "\n") {
			if got := ansi.StringWidth(ln); got > sz.w {
				t.Errorf("%dx%d: detail line %d is %d cells wide", sz.w, sz.h, i+1, got)
			}
		}
		// The reading at the end of the latency line is the point of the line.
		if !strings.Contains(ansi.Strip(frame), "now 1.2345s") {
			t.Errorf("%dx%d: latency reading cut off:\n%s", sz.w, sz.h, ansi.Strip(m.detailLatencySection()))
		}
	}
}

func TestWatchFramesFit(t *testing.T) {
	for _, sz := range sizes {
		m := sweepModel(30)
		resize(m, sz.w, sz.h)
		m.watching, m.watchHosts, m.hist = true, m.hosts, map[string]*hostHist{}
		for _, h := range m.hosts {
			hh := &hostHist{}
			for i := 0; i < 320; i++ {
				hh.add(scan.Sample{IP: h.IP, Up: true, RTT: 123456 * time.Microsecond})
			}
			m.hist[h.IP] = hh
		}
		assertFits(t, m.View(), sz.w, sz.h)
		// The selected row is padded to the bar's width; its RTT must survive.
		sel := ansi.Strip(m.watchRow(m.watchHosts[0], m.heatWidth()))
		if got := ansi.StringWidth(sel); got > sz.w-1 {
			t.Errorf("%dx%d: watch row is %d cells, the selection bar is %d", sz.w, sz.h, got, sz.w-1)
		}
	}
}

// ---- conns ------------------------------------------------------------------

func connsModel(n int) *ConnsModel {
	m := NewConnsModel(nil, 2*time.Second, time.Second)
	var socks []conns.Socket
	for i := 0; i < n; i++ {
		s := conns.Socket{
			Proto: "tcp6", LocalAddr: "2001:db8:1111:2222:e1f2:a3b4:c5d6:e7f8", LocalPort: 40000 + i,
			RemoteAddr: "2001:db8::10", RemotePort: 443, State: "ESTABLISHED",
			PID: 1000 + i%5, Process: fmt.Sprintf("service-%d", i%5),
			Info: &conns.TCPInfo{RTT: uint32(1000 * (i + 1)), TotalRetrans: uint32(i % 3)},
		}
		switch {
		case i%10 == 3:
			s.State, s.Flags, s.Remedy = "CLOSE_WAIT", []string{"close-wait"}, "restart it"
		case i%2 == 1:
			s.State, s.PID, s.Process, s.Info = "TIME_WAIT", 0, "", nil
		}
		socks = append(socks, s)
	}
	m.Update(connsReportMsg{report: &conns.Report{Host: "h", Sockets: socks}})
	return m
}

func TestConnsFramesFitEveryTerminal(t *testing.T) {
	for _, sz := range sizes {
		m := connsModel(80)
		resize(m, sz.w, sz.h)
		assertFits(t, m.View(), sz.w, sz.h)
		press(m, "enter") // inspector open
		assertFits(t, m.View(), sz.w, sz.h)
		press(m, "t", "pgdown")
		assertFits(t, m.View(), sz.w, sz.h)
		press(m, "?")
		assertFits(t, m.View(), sz.w, sz.h)
	}
}

func TestConnsFlagsAreVisibleAt80Columns(t *testing.T) {
	m := connsModel(40)
	resize(m, 80, 24)
	frame := ansi.Strip(m.View())
	if !strings.Contains(frame, "close-wait") {
		t.Errorf("the flag is not on an 80-column screen:\n%s", frame)
	}
	// The remote port must survive too: an address cut before its port names
	// a host but not a service.
	if !strings.Contains(frame, "]:443") {
		t.Errorf("remote port truncated away:\n%s", frame)
	}
}

func TestConnsCountsTimeWaitInsteadOfListingIt(t *testing.T) {
	m := connsModel(40)
	resize(m, 120, 40)
	for _, s := range m.visibleSockets() {
		if s.State == "TIME_WAIT" {
			t.Fatal("an unflagged TIME_WAIT socket is listed by default")
		}
	}
	if m.hiddenTW == 0 || !strings.Contains(ansi.Strip(m.View()), "TIME_WAIT not listed") {
		t.Error("the folded TIME_WAIT sockets are not accounted for on screen")
	}
	press(m, "t")
	if m.visibleCount() != 40 {
		t.Errorf("t shows %d sockets, want all 40", m.visibleCount())
	}
}

// The table is re-read every interval. The cursor must stay on the connection,
// not on the row number.
func TestConnsCursorFollowsTheSocketAcrossARefresh(t *testing.T) {
	m := connsModel(40)
	resize(m, 120, 40)
	press(m, "down", "down", "down", "down", "down")
	want, _ := m.selectedSocket()

	// The next report has the same sockets in a different order, plus new
	// flagged ones that sort to the top.
	next := append([]conns.Socket(nil), m.report.Sockets...)
	for i, j := 0, len(next)-1; i < j; i, j = i+1, j-1 {
		next[i], next[j] = next[j], next[i]
	}
	next = append(next, conns.Socket{Proto: "tcp", LocalAddr: "10.0.0.1", LocalPort: 1, RemoteAddr: "10.0.0.2",
		RemotePort: 2, State: "CLOSE_WAIT", Process: "aaa", PID: 9, Flags: []string{"close-wait"}})
	m.Update(connsReportMsg{report: &conns.Report{Sockets: next}})

	got, _ := m.selectedSocket()
	if sockKey(got) != sockKey(want) {
		t.Errorf("cursor moved from %s to %s on refresh", sockKey(want), sockKey(got))
	}
}

func TestConnsSocketsWithNoOwnerSortLast(t *testing.T) {
	m := connsModel(40)
	press(m, "t")
	socks := m.visibleSockets()
	sawOrphan := false
	for _, s := range socks {
		if len(s.Flags) > 0 {
			continue
		}
		if s.Process == "" {
			sawOrphan = true
		} else if sawOrphan {
			t.Fatal("an attributed socket sorts after an unattributed one")
		}
	}
}

// ---- cursor -----------------------------------------------------------------

func TestCursorWindowScrollsOnlyWhenItMust(t *testing.T) {
	var c cursor
	const n, page = 100, 10
	for i := 0; i < 15; i++ {
		c.key("down", n, page)
	}
	start, end := c.window(n, page)
	if start != 6 || end != 16 {
		t.Fatalf("window = [%d,%d), want [6,16)", start, end)
	}
	// Moving up inside the page must not scroll it.
	c.key("up", n, page)
	if s, _ := c.window(n, page); s != 6 {
		t.Errorf("moving up within the page scrolled it to %d", s)
	}
	c.key("G", n, page)
	if s, e := c.window(n, page); c.sel != 99 || s != 90 || e != 100 {
		t.Errorf("G: sel=%d window=[%d,%d)", c.sel, s, e)
	}
	c.key("g", n, page)
	if s, _ := c.window(n, page); c.sel != 0 || s != 0 {
		t.Errorf("g: sel=%d start=%d", c.sel, s)
	}
	c.key("pgdown", n, page)
	if c.sel != 10 {
		t.Errorf("pgdown: sel=%d, want 10", c.sel)
	}
	// A list that shrinks under the cursor leaves it on a real row.
	if s, e := c.window(3, page); c.sel != 2 || s != 0 || e != 3 {
		t.Errorf("after shrinking: sel=%d window=[%d,%d)", c.sel, s, e)
	}
	// And an empty list is not a crash.
	c.window(0, page)
	c.key("down", 0, page)
}

func TestFitHostPortKeepsThePort(t *testing.T) {
	const v6 = "2600:9000:20c8:bc00:c:28df:8a40:93a1"
	got := fitHostPort(v6, 443, 28)
	if ansi.StringWidth(got) != 28 {
		t.Errorf("width = %d, want 28: %q", ansi.StringWidth(got), got)
	}
	if !strings.HasPrefix(got, "[2600:9000:") || !strings.HasSuffix(got, "…]:443") {
		t.Errorf("got %q, want the address start and the whole port", got)
	}
	if got := fitHostPort("10.0.0.1", 443, 28); got != "10.0.0.1:443" {
		t.Errorf("an address that fits was altered: %q", got)
	}
}

// A host found only by its ARP answer ignores ping by definition. Watching it
// by ping showed a red ✗ at 100% loss — a device that looked dead and was not.
func TestWatchDoesNotCallAnARPOnlyHostDown(t *testing.T) {
	m := sweepModel(3)
	resize(m, 120, 36)
	m.hosts[1].Flags = []string{scan.FlagARPOnly}
	m.watching, m.watchHosts, m.hist = true, m.hosts, map[string]*hostHist{}
	for _, h := range m.hosts {
		hh := &hostHist{}
		for i := 0; i < 30; i++ {
			hh.add(scan.Sample{IP: h.IP, Up: h.IP != m.hosts[1].IP, RTT: time.Millisecond})
		}
		m.hist[h.IP] = hh
	}
	row := ansi.Strip(m.watchRow(m.hosts[1], m.heatWidth()))
	if strings.Contains(row, "✗") || strings.Contains(row, "100%") {
		t.Errorf("arp-only host rendered as down: %q", row)
	}
	if !strings.Contains(row, "ignores ping") {
		t.Errorf("arp-only host should say why it has no history: %q", row)
	}
	assertFits(t, m.View(), 120, 36)

	// Once it answers a ping it is watched like any other host.
	m.hist[m.hosts[1].IP].add(scan.Sample{IP: m.hosts[1].IP, Up: true, RTT: time.Millisecond})
	if row := ansi.Strip(m.watchRow(m.hosts[1], m.heatWidth())); strings.Contains(row, "ignores ping") {
		t.Errorf("a host that answered a ping is not arp-only any more: %q", row)
	}
}
