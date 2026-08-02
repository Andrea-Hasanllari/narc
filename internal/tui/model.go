// Package tui renders narc's live subnet dashboard with Bubble Tea.
package tui

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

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
type detailMsg *hostdetail.Report
type detailOSMsg struct {
	matches []hostdetail.OSMatch
	err     error
}
type detailSampleMsg scan.Sample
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
	cidr string
	opts scan.Options

	hosts []scan.Host
	byIP  map[string]int

	results  <-chan scan.Host
	cancel   context.CancelFunc
	total    int
	done     int
	scanning bool
	start    time.Time

	prev       *snapshot.Snapshot
	diff       map[string]snapshot.Change
	noSnapshot bool  // don't record this sweep to disk
	snapErr    error // why the last save failed, if it did

	sortBy    sortMode
	filter    string
	filtering bool
	selected  int

	// watch mode: live per-host ping monitoring
	watching    bool
	samples     <-chan scan.Sample
	watchCancel context.CancelFunc
	watchHosts  []scan.Host          // stable, IP-sorted host metadata being watched
	hist        map[string]*hostHist // IP → rolling sample history
	watchStart  time.Time

	// host detail drilldown ("enter" on a row): services/certs probe + a
	// single-host ping monitor for the latency sparkline.
	detailing       bool
	detailIP        string
	detailReport    *hostdetail.Report
	detailLoading   bool
	detailStart     time.Time
	detailCancel    context.CancelFunc
	detailHist      *hostHist
	detailSamples   <-chan scan.Sample
	detailMonCancel context.CancelFunc
	detailOS        []hostdetail.OSMatch
	detailOSErr     error
	detailOSLoading bool
	detailOSDone    bool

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
		cidr: cidr,
		opts: opts,
		byIP: map[string]int{},
		prev: prev,
		diff: map[string]snapshot.Change{},
	}
	m.startScan(sc)
	return m, nil
}

func (m *Model) startScan(sc *scan.Scanner) {
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.results = sc.Run(ctx)
	m.total = len(sc.IPs)
	m.done = 0
	m.scanning = true
	m.start = time.Now()
	m.hosts = nil
	m.byIP = map[string]int{}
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
			if i, ok := m.byIP[h.IP]; ok {
				m.hosts[i] = h
			} else {
				m.byIP[h.IP] = len(m.hosts)
				m.hosts = append(m.hosts, h)
			}
		}
		return m, waitForHost(m.results)

	case scanDoneMsg:
		m.scanning = false
		m.finishScan()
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
		m.detailReport = (*hostdetail.Report)(msg)
		m.detailLoading = false
		return m, nil

	case detailOSMsg:
		m.detailOS = msg.matches
		m.detailOSErr = msg.err
		m.detailOSLoading = false
		m.detailOSDone = true
		return m, nil

	case detailSampleMsg:
		s := scan.Sample(msg)
		if m.detailHist != nil {
			m.detailHist.add(s)
		}
		return m, waitForDetailSample(m.detailSamples)

	case detailMonClosedMsg:
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m *Model) finishScan() {
	scan.Finalize(m.hosts)
	m.diff = snapshot.Diff(m.prev, m.hosts)
	// surface GONE hosts as rows so they're visible, not silently missing.
	for ip, ch := range m.diff {
		if ch == snapshot.Gone {
			if _, ok := m.byIP[ip]; !ok {
				m.byIP[ip] = len(m.hosts)
				m.hosts = append(m.hosts, scan.Host{IP: ip})
			}
		}
	}
	if !m.noSnapshot {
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
		case tea.KeyEnter, tea.KeyEsc:
			m.filtering = false
		case tea.KeyBackspace:
			if len(m.filter) > 0 {
				m.filter = m.filter[:len(m.filter)-1]
			}
		case tea.KeyRunes:
			m.filter += string(msg.Runes)
		}
		return m, nil
	}

	if m.watching {
		switch msg.String() {
		case "q", "ctrl+c":
			m.stopWatch()
			if m.cancel != nil {
				m.cancel()
			}
			return m, tea.Quit
		case "w", "esc":
			m.stopWatch()
		case "up", "k":
			if m.selected > 0 {
				m.selected--
			}
		case "down", "j":
			if m.selected < len(m.watchHosts)-1 {
				m.selected++
			}
		}
		return m, nil
	}

	if m.detailing {
		switch msg.String() {
		case "q", "ctrl+c":
			m.stopDetail()
			if m.cancel != nil {
				m.cancel()
			}
			return m, tea.Quit
		case "esc", "enter":
			m.stopDetail()
		case "r":
			if !m.detailLoading {
				if i, ok := m.byIP[m.detailIP]; ok {
					return m, m.startDetail(m.hosts[i])
				}
			}
		case "o":
			if !m.detailOSLoading && !m.detailOSDone {
				m.detailOSLoading = true
				return m, fetchOS(context.Background(), m.detailIP)
			}
		}
		return m, nil
	}

	switch msg.String() {
	case "q", "ctrl+c":
		if m.cancel != nil {
			m.cancel()
		}
		return m, tea.Quit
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
	case "enter":
		rows := m.visibleRows()
		if m.scanning || len(rows) == 0 || m.selected >= len(rows) {
			return m, nil
		}
		h := m.hosts[rows[m.selected]]
		if !h.Alive {
			return m, nil
		}
		return m, m.startDetail(h)
	case "/":
		m.filtering = true
		m.filter = ""
	case "esc":
		m.filter = ""
	case "up", "k":
		if m.selected > 0 {
			m.selected--
		}
	case "down", "j":
		if m.selected < len(m.visibleRows())-1 {
			m.selected++
		}
	}
	return m, nil
}

// visibleRows returns indices into m.hosts that pass the filter, sorted.
func (m *Model) visibleRows() []int {
	idx := make([]int, 0, len(m.hosts))
	f := strings.ToLower(m.filter)
	for i, h := range m.hosts {
		if f != "" {
			hay := strings.ToLower(h.IP + " " + h.Hostname + " " + h.MAC)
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
			return ha.RTT < hb.RTT
		case sortPorts:
			return len(ha.OpenPorts) > len(hb.OpenPorts)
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
		return "-"
	}
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}
