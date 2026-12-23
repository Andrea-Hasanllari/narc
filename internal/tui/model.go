// Package tui renders narc's live subnet dashboard with Bubble Tea.
package tui

import (
	"context"
	"maps"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/hostdetail"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/snapshot"
)

// ---- messages -------------------------------------------------------------

type hostMsg scan.Host
type scanDoneMsg struct{}
type tickMsg time.Time
type sampleMsg scan.Sample
type watchClosedMsg struct{}

// The detail view's messages carry the context of the request they answer.
// Closing the view cancels it, and an answer to a cancelled request belongs to
// a host that is no longer on the screen (F115).
type detailMsg struct {
	ctx context.Context
	r   *hostdetail.Report
}
type detailOSMsg struct {
	ctx     context.Context
	matches []hostdetail.OSMatch
	err     error
}
type detailSampleMsg struct {
	ctx context.Context
	s   scan.Sample
}
type detailMonClosedMsg struct{}

// ---- model ----------------------------------------------------------------

type sortMode int

const (
	sortIP sortMode = iota
	sortRTT
	sortPorts
	sortModeCount
)

func (s sortMode) String() string {
	switch s {
	case sortRTT:
		return "rtt"
	case sortPorts:
		return "ports"
	default:
		return "ip"
	}
}

// Model is the subnet dashboard state.
type Model struct {
	cidr    string
	gateway string // this host's default gateway, to mark its row
	opts    scan.Options

	hosts []scan.Host
	byIP  map[string]int

	sweep    *scan.Scanner // the sweep results comes from
	results  <-chan scan.Host
	cancel   context.CancelFunc
	swept    []net.IP // the addresses this sweep covers
	total    int
	done     int
	scanning bool
	start    time.Time
	// elapsed is how long the sweep took, fixed when it finished. The header
	// used to print time.Since(start) on every frame, so a 4.5s sweep read
	// "done in 1m3s" a minute later.
	elapsed time.Duration
	// seen is the set of addresses that answered during the sweep in progress.
	// A rescan keeps the previous rows on screen and updates them in place;
	// this is what tells it, at the end, which of them did not answer again.
	seen map[string]bool

	prev       *snapshot.Snapshot
	diff       map[string]snapshot.Change
	noSnapshot bool  // don't record this sweep to disk
	snapErr    error // why the last save failed, if it did

	sortBy    sortMode
	filter    string
	filtering bool
	cur       cursor // selection + scroll over the host table
	// selIP is the address the cursor is on. The cursor follows the host, not
	// the row number: rows arrive during a sweep and move when the sort or the
	// filter changes, and an index would slide onto whatever landed there.
	selIP    string
	showHelp bool

	// watch mode: live per-host ping monitoring
	watching    bool
	samples     <-chan scan.Sample
	watchCancel context.CancelFunc
	watchHosts  []scan.Host          // stable, IP-sorted host metadata being watched
	wcur        cursor               // selection + scroll over the watch list
	hist        map[string]*hostHist // IP → rolling sample history
	watchStart  time.Time

	// host detail drilldown ("enter" on a row): services/certs probe + a
	// single-host ping monitor for the latency sparkline.
	detailing       bool
	detailIP        string
	detailReport    *hostdetail.Report
	detailLoading   bool
	detailDeep      bool // the probe in flight (or last finished) included nmap -sV
	detailStart     time.Time
	detailElapsed   time.Duration // fixed when the probe returned
	detailCtx       context.Context
	detailCancel    context.CancelFunc
	detailHist      *hostHist
	detailSamples   <-chan scan.Sample
	detailMonCancel context.CancelFunc
	detailOS        []hostdetail.OSMatch
	detailOSErr     error
	detailOSLoading bool
	detailOSDone    bool
	detailOSCancel  context.CancelFunc // stops an nmap -O still running when the view closes

	width, height int
	err           error
}

// NewModel builds the dashboard and kicks off the first sweep.
func NewModel(cidr string, opts scan.Options) (*Model, error) {
	sc, err := scan.New(cidr, opts)
	if err != nil {
		return nil, err
	}
	prev, _ := snapshot.LoadLatest(cidr)
	m := &Model{
		cidr:    cidr,
		gateway: doctor.Locate().Gateway,
		opts:    opts,
		byIP:    map[string]int{},
		prev:    prev,
		diff:    map[string]snapshot.Change{},
	}
	m.startScan(sc)
	return m, nil
}

func (m *Model) startScan(sc *scan.Scanner) {
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.sweep = sc
	m.results = sc.Run(ctx)
	m.swept = sc.IPs
	m.total = len(sc.IPs)
	m.done = 0
	m.scanning = true
	m.start = time.Now()
	// The rows from the previous sweep stay where they are. Blanking the table
	// for a rescan threw away a screen of answers to show "probing…", and took
	// the cursor's host with it.
	m.seen = map[string]bool{}
}

func (m *Model) Init() tea.Cmd {
	return tea.Batch(waitForHost(m.results), tick())
}

func waitForHost(ch <-chan scan.Host) tea.Cmd {
	return func() tea.Msg {
		h, ok := <-ch
		if !ok {
			return scanDoneMsg{}
		}
		return hostMsg(h)
	}
}

func tick() tea.Cmd {
	return tea.Tick(250*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case tickMsg:
		if m.scanning {
			return m, tick()
		}
		return m, nil

	case hostMsg:
		h := scan.Host(msg)
		m.done++
		if h.Alive {
			m.seen[h.IP] = true
			if i, ok := m.byIP[h.IP]; ok {
				m.hosts[i] = h
			} else {
				m.byIP[h.IP] = len(m.hosts)
				m.hosts = append(m.hosts, h)
			}
			m.reseek()
		}
		return m, waitForHost(m.results)

	case scanDoneMsg:
		m.scanning = false
		m.elapsed = time.Since(m.start)
		m.finishScan()
		m.reseek()
		return m, nil

	case sampleMsg:
		s := scan.Sample(msg)
		if h, ok := m.hist[s.IP]; ok {
			h.add(s)
		}
		return m, waitForSample(m.samples)

	case watchClosedMsg:
		return m, nil

	case detailMsg:
		if msg.ctx.Err() != nil {
			return m, nil
		}
		m.detailReport = msg.r
		m.detailLoading = false
		m.detailElapsed = time.Since(m.detailStart)
		return m, nil

	case detailOSMsg:
		if msg.ctx.Err() != nil {
			return m, nil
		}
		m.detailOS = msg.matches
		m.detailOSErr = msg.err
		m.detailOSLoading = false
		m.detailOSDone = true
		return m, nil

	case detailSampleMsg:
		if msg.ctx.Err() != nil {
			return m, nil
		}
		m.detailHist.add(msg.s)
		return m, waitForDetailSample(msg.ctx, m.detailSamples)

	case detailMonClosedMsg:
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m *Model) finishScan() {
	// Drop the rows that did not answer this time — hosts carried over from the
	// previous sweep, and that sweep's GONE markers. The diff below puts back
	// whichever of them the last snapshot says should be reported as gone.
	kept := m.hosts[:0]
	m.byIP = map[string]int{}
	for _, h := range m.hosts {
		if m.seen[h.IP] {
			m.byIP[h.IP] = len(kept)
			kept = append(kept, h)
		}
	}
	m.hosts = kept

	// Devices that answered only ARP during this sweep (see scan.AddARPOnly).
	for _, h := range scan.AddARPOnly(m.hosts, m.swept, m.start)[len(m.hosts):] {
		m.byIP[h.IP] = len(m.hosts)
		m.hosts = append(m.hosts, h)
	}

	scan.Finalize(m.hosts)
	scan.MarkGateway(m.hosts, m.gateway)
	m.diff = snapshot.Diff(m.prev, m.hosts)
	// A sweep this machine could not finish is no evidence that a host left, and
	// recording it would make the next one report the missing hosts as new.
	var incomplete error
	if m.sweep != nil {
		incomplete = m.sweep.Err()
	}
	if incomplete != nil {
		maps.DeleteFunc(m.diff, func(_ string, ch snapshot.Change) bool { return ch == snapshot.Gone })
	}
	// surface GONE hosts as rows so they're visible, not silently missing.
	for ip, ch := range m.diff {
		if ch == snapshot.Gone {
			if _, ok := m.byIP[ip]; !ok {
				m.byIP[ip] = len(m.hosts)
				m.hosts = append(m.hosts, scan.Host{IP: ip})
			}
		}
	}
	switch {
	case incomplete != nil:
		m.snapErr = incomplete
	case !m.noSnapshot:
		// Reported in the header rather than discarded: a full disk used to
		// mean no snapshot, no diff next time, and no way to know why.
		m.snapErr = snapshot.Save(m.cidr, aliveOnly(m.hosts))
	}
}

// SetNoSnapshot suppresses writing this sweep to disk. The previous snapshot is
// still loaded, so the NEW/GONE/CHANGED diff survives — what's suppressed is
// adding another file of client hostnames and MACs to this machine (⑪).
func (m *Model) SetNoSnapshot(v bool) { m.noSnapshot = v }

func aliveOnly(hosts []scan.Host) []scan.Host {
	out := make([]scan.Host, 0, len(hosts))
	for _, h := range hosts {
		if h.Alive {
			out = append(out, h)
		}
	}
	return out
}

func (m *Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.filtering {
		switch msg.Type {
		case tea.KeyEnter:
			m.filtering = false
		case tea.KeyEsc:
			m.filtering, m.filter = false, ""
		case tea.KeyBackspace:
			// One character, not one byte: a filter typed in anything but
			// ASCII used to be left holding half a rune.
			if r := []rune(m.filter); len(r) > 0 {
				m.filter = string(r[:len(r)-1])
			}
		case tea.KeyRunes, tea.KeySpace:
			m.filter += string(msg.Runes)
		}
		m.reseek()
		return m, nil
	}

	key := msg.String()
	if m.showHelp {
		// Any key closes help; q still quits, because being stuck behind an
		// overlay is the worst time to learn a second way out.
		m.showHelp = false
		if key != "q" && key != "ctrl+c" {
			return m, nil
		}
	}
	if key == "?" {
		m.showHelp = true
		return m, nil
	}

	if m.watching {
		switch key {
		case "q", "ctrl+c":
			return m.quit()
		case "w", "esc":
			m.stopWatch()
		default:
			m.wcur.key(key, len(m.watchHosts), m.pageRows())
		}
		return m, nil
	}

	if m.detailing {
		switch key {
		case "q", "ctrl+c":
			return m.quit()
		case "esc", "enter", "backspace":
			m.stopDetail()
		case "r":
			if !m.detailLoading {
				if i, ok := m.byIP[m.detailIP]; ok {
					return m, m.startDetail(m.hosts[i])
				}
			}
		case "v":
			// Re-probe with nmap's version scan. The existing report stays on
			// screen while it runs — replacing it with "probing…" would throw
			// away an answer to fetch a more detailed one.
			if i, ok := m.byIP[m.detailIP]; ok && !m.detailLoading && m.detailCancel != nil {
				m.detailLoading, m.detailDeep = true, true
				m.detailStart = time.Now()
				ctx, cancel := context.WithCancel(context.Background())
				m.detailCancel()
				m.detailCtx, m.detailCancel = ctx, cancel
				return m, fetchDetail(ctx, m.detailIP, append([]int(nil), m.hosts[i].OpenPorts...), true)
			}
		case "o":
			if !m.detailOSLoading && !m.detailOSDone {
				m.detailOSLoading = true
				// Tied to the view, not to the process: nmap -O runs for up
				// to half a minute, and used to keep running after the user
				// had left the screen it was for — or quit narc.
				ctx, cancel := context.WithCancel(context.Background())
				m.detailOSCancel = cancel
				return m, fetchOS(ctx, m.detailIP)
			}
		}
		return m, nil
	}

	switch key {
	case "q", "ctrl+c":
		return m.quit()
	case "w":
		if m.scanning {
			return m, nil
		}
		m.startWatch()
		if m.watching {
			return m, waitForSample(m.samples)
		}
		return m, nil
	case "r":
		if m.scanning {
			return m, nil
		}
		if m.cancel != nil {
			m.cancel()
		}
		m.prev, _ = snapshot.LoadLatest(m.cidr)
		sc, err := scan.New(m.cidr, m.opts)
		if err != nil {
			m.err = err
			return m, nil
		}
		m.startScan(sc)
		return m, tea.Batch(waitForHost(m.results), tick())
	case "s":
		m.sortBy = (m.sortBy + 1) % sortModeCount
		m.reseek()
	case "enter":
		rows := m.visibleRows()
		if len(rows) == 0 {
			return m, nil
		}
		m.cur.clamp(len(rows))
		h := m.hosts[rows[m.cur.sel]]
		if !h.Alive {
			return m, nil
		}
		return m, m.startDetail(h)
	case "/":
		m.filtering = true
	case "esc":
		m.filter = ""
		m.reseek()
	default:
		rows := m.visibleRows()
		if m.cur.key(key, len(rows), m.pageRows()) && len(rows) > 0 {
			m.selIP = m.hosts[rows[m.cur.sel]].IP
		}
	}
	return m, nil
}

// quit stops everything in flight and ends the program.
func (m *Model) quit() (tea.Model, tea.Cmd) {
	m.stopWatch()
	m.stopDetail()
	if m.cancel != nil {
		m.cancel()
	}
	return m, tea.Quit
}

// reseek puts the cursor back on the host it was following after anything that
// can move rows: a new result, a different sort, an edit to the filter. When
// that host is no longer listed the cursor stays near where it was and adopts
// whatever is there, so there is always exactly one highlighted row.
func (m *Model) reseek() {
	rows := m.visibleRows()
	at := -1
	if m.selIP != "" {
		for vi, i := range rows {
			if m.hosts[i].IP == m.selIP {
				at = vi
				break
			}
		}
	}
	m.cur.seek(at, len(rows))
	if len(rows) > 0 {
		m.selIP = m.hosts[rows[m.cur.sel]].IP
	}
}

// pageRows is how many table rows fit: the screen less the header, its blank
// line, the column titles, the "… n more" line, and the two footer lines.
func (m *Model) pageRows() int {
	if n := m.height - 6; n > 3 {
		return n
	}
	return 3
}

// visibleRows returns indices into m.hosts that pass the filter, sorted.
func (m *Model) visibleRows() []int {
	idx := make([]int, 0, len(m.hosts))
	f := strings.ToLower(m.filter)
	for i, h := range m.hosts {
		if f != "" {
			// Everything on the row is searchable, including what narc
			// concluded about it — "new", "gone", "no-icmp" and a port number
			// are the things one actually filters a sweep by.
			hay := strings.ToLower(strings.Join([]string{
				h.IP, h.Hostname, h.MAC, h.Vendor, portsString(h.OpenPorts),
				strings.Join(h.Flags, " "), string(m.diff[h.IP]),
			}, " "))
			if !strings.Contains(hay, f) {
				continue
			}
		}
		idx = append(idx, i)
	}
	sort.SliceStable(idx, func(a, b int) bool {
		ha, hb := m.hosts[idx[a]], m.hosts[idx[b]]
		switch m.sortBy {
		case sortRTT:
			// A host that did not answer ping has no RTT, not a zero one, so
			// it sorts after every host that did rather than ahead of them.
			if ha.ICMP != hb.ICMP {
				return ha.ICMP
			}
			if ha.RTT != hb.RTT {
				return ha.RTT < hb.RTT
			}
			return ipLess(ha.IP, hb.IP)
		case sortPorts:
			if len(ha.OpenPorts) != len(hb.OpenPorts) {
				return len(ha.OpenPorts) > len(hb.OpenPorts)
			}
			return ipLess(ha.IP, hb.IP)
		default:
			return ipLess(ha.IP, hb.IP)
		}
	})
	return idx
}

func ipLess(a, b string) bool {
	ia, ib := net.ParseIP(a), net.ParseIP(b)
	if ia == nil || ib == nil {
		return a < b
	}
	a4, b4 := ia.To4(), ib.To4()
	if a4 != nil && b4 != nil {
		for i := 0; i < 4; i++ {
			if a4[i] != b4[i] {
				return a4[i] < b4[i]
			}
		}
		return false
	}
	return a < b
}

func portsString(ports []int) string {
	if len(ports) == 0 {
		return "—"
	}
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

// Close stops everything the panel has running: a sweep, a watch, a detail
// probe. The app calls it on quit; the standalone panel does it in quit().
func (m *Model) Close() {
	m.stopWatch()
	m.stopDetail()
	if m.cancel != nil {
		m.cancel()
	}
}

// Capturing reports whether the panel is taking typed text (the filter), so a
// parent must pass every key through rather than read '1' or 'q' as its own.
func (m *Model) Capturing() bool { return m.filtering }

// SelectedTarget is what `why` should be pointed at for the row under the
// cursor: the host's address, and a port worth asking about — 443 if it is
// open, else the first open port, else none. ok is false with no host.
func (m *Model) SelectedTarget() (host string, port int, ok bool) {
	ip := m.detailIP
	if !m.detailing {
		if m.watching {
			if len(m.watchHosts) == 0 {
				return "", 0, false
			}
			m.wcur.clamp(len(m.watchHosts))
			ip = m.watchHosts[m.wcur.sel].IP
		} else {
			rows := m.visibleRows()
			if len(rows) == 0 {
				return "", 0, false
			}
			m.cur.clamp(len(rows))
			ip = m.hosts[rows[m.cur.sel]].IP
		}
	}
	i, found := m.byIP[ip]
	if !found {
		return ip, 0, ip != ""
	}
	for _, p := range m.hosts[i].OpenPorts {
		if p == 443 {
			return ip, 443, true
		}
	}
	if len(m.hosts[i].OpenPorts) > 0 {
		return ip, m.hosts[i].OpenPorts[0], true
	}
	return ip, 0, true
}
