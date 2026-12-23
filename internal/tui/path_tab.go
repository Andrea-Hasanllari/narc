package tui

import (
	"context"
	"fmt"
	"github.com/charmbracelet/x/ansi"
	"net"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/path"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/why"
	tea "github.com/charmbracelet/bubbletea"
)

// PathModel is `narc path`, live: the hop walk repeated once a second with a
// loss and latency history per hop — mtr's screen — and narc's MTU verdict
// underneath it, which mtr does not have.
//
// One walk says where packets stop. Repeated, it says which hop is losing
// them some of the time, which is the question a flaky path actually asks.
type PathModel struct {
	target string // as typed
	ip     string

	editing bool
	input   string

	ctx    context.Context
	cancel context.CancelFunc
	gen    int // bumped on every new target, so a late round for the old one is dropped

	rounds  int
	running bool
	hops    map[int]*pathHop
	maxTTL  int
	mtu     *path.MTU
	err     error
	started time.Time

	width, height int
}

type pathHop struct {
	ip, name string
	hist     hostHist
	best     time.Duration
	worst    time.Duration
	sum      time.Duration
	n        int
}

type pathRoundMsg struct {
	gen  int
	r    *path.Report
	full bool
}
type pathResolvedMsg struct {
	gen int
	ip  string
	err error
}
type pathNextMsg struct{ gen int }

func NewPathModel() *PathModel {
	return &PathModel{editing: true, input: "1.1.1.1"}
}

func (m *PathModel) Init() tea.Cmd { return nil }

// Capturing reports whether the target is being typed.
func (m *PathModel) Capturing() bool { return m.editing }

// Close stops the walk.
func (m *PathModel) Close() {
	if m.cancel != nil {
		m.cancel()
	}
}

// Start walks to target, replacing any walk in progress.
func (m *PathModel) Start(target string) tea.Cmd {
	m.Close()
	m.target, m.input, m.editing = target, target, false
	m.gen++
	m.rounds, m.hops, m.maxTTL, m.mtu, m.err, m.ip = 0, map[int]*pathHop{}, 0, nil, nil, ""
	m.started = time.Now()
	m.ctx, m.cancel = context.WithCancel(context.Background())

	// The lookup can take seconds, and nothing on the screen moves while Start
	// runs (F124).
	m.running = true
	ctx, gen := m.ctx, m.gen
	return func() tea.Msg {
		ip, err := resolveTarget(ctx, target)
		return pathResolvedMsg{gen, ip, err}
	}
}

// resolveTarget picks the address to walk: a literal as given, a name the way
// this host's applications would (IPv6 first when there is a route for it), so
// the tab shows the path the software here is actually using.
func resolveTarget(ctx context.Context, target string) (string, error) {
	if ip := net.ParseIP(strings.Trim(target, "[]")); ip != nil {
		return ip.String(), nil
	}
	cctx, cancel := context.WithTimeout(ctx, why.LookupTime)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(cctx, target)
	if err != nil || len(addrs) == 0 {
		return "", fmt.Errorf("%s does not resolve: %v", target, err)
	}
	return why.PreferredAddr(addrs), nil
}

// round runs one walk. The first is a full `narc path` — names and the MTU
// probe; the rest are hops only, which is what changes from second to second.
func (m *PathModel) round(full bool) tea.Cmd {
	m.running = true
	ctx, gen, target, ip := m.ctx, m.gen, m.target, m.ip
	return func() tea.Msg {
		o := path.DefaultOptions()
		o.ProbeTimeout = 700 * time.Millisecond
		o.SkipMTU, o.ResolveNames = !full, full
		r := path.Run(ctx, target, ip, o)
		return pathRoundMsg{gen: gen, r: r, full: full}
	}
}

func (m *PathModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case pathResolvedMsg:
		if msg.gen != m.gen {
			return m, nil
		}
		if msg.err != nil {
			m.running, m.err = false, msg.err
			return m, nil
		}
		m.ip = msg.ip
		return m, m.round(true)
	case pathRoundMsg:
		if msg.gen != m.gen {
			return m, nil
		}
		m.running = false
		m.absorb(msg.r, msg.full)
		gen := m.gen
		return m, tea.Tick(time.Second, func(time.Time) tea.Msg { return pathNextMsg{gen} })
	case pathNextMsg:
		if msg.gen == m.gen && !m.running && m.ctx != nil && m.ctx.Err() == nil {
			return m, m.round(false)
		}
	case tea.KeyMsg:
		if m.editing && msg.Type == tea.KeyRunes {
			// A paste, or keys sent faster than they are read, arrive as one
			// message with several runes.
			m.input += string(msg.Runes)
			return m, nil
		}
		return m.key(msg.String())
	}
	return m, nil
}

func (m *PathModel) key(k string) (tea.Model, tea.Cmd) {
	if m.editing {
		switch k {
		case "enter":
			if strings.TrimSpace(m.input) != "" {
				return m, m.Start(strings.TrimSpace(m.input))
			}
		case "esc":
			if m.target != "" {
				m.editing, m.input = false, m.target
			}
		case " ":
			// targets never contain spaces
		case "backspace":
			if r := []rune(m.input); len(r) > 0 {
				m.input = string(r[:len(r)-1])
			}
		}
		return m, nil
	}
	switch k {
	case "e", "/":
		m.editing = true
	case "m":
		// Re-measure the MTU on the next round.
		switch {
		case m.running:
		case m.ip == "": // the name did not resolve: try that again first
			return m, m.Start(m.target)
		default:
			return m, m.round(true)
		}
	}
	return m, nil
}

func (m *PathModel) absorb(r *path.Report, full bool) {
	m.rounds++
	if full {
		mt := r.MTU
		m.mtu = &mt
	}
	if len(r.Hops) == 0 && len(r.Skipped) > 0 {
		m.err = fmt.Errorf("%s", strings.Join(r.Skipped, "; "))
		return
	}
	m.err = nil
	seen := map[int]bool{}
	for _, h := range r.Hops {
		seen[h.TTL] = true
		ph := m.hops[h.TTL]
		if ph == nil {
			ph = &pathHop{}
			m.hops[h.TTL] = ph
		}
		if h.IP != "" {
			ph.ip = h.IP
		}
		if h.Name != "" {
			ph.name = h.Name
		}
		s := scan.Sample{IP: h.IP, Up: !h.Silent && h.IP != "", RTT: h.RTT}
		ph.hist.add(s)
		if s.Up {
			if ph.n == 0 || h.RTT < ph.best {
				ph.best = h.RTT
			}
			if h.RTT > ph.worst {
				ph.worst = h.RTT
			}
			ph.sum += h.RTT
			ph.n++
		}
		if h.TTL > m.maxTTL {
			m.maxTTL = h.TTL
		}
	}
	// A hop the walk did not reach this round (it stopped earlier) is a loss
	// for every hop beyond it.
	for ttl, ph := range m.hops {
		if !seen[ttl] {
			ph.hist.add(scan.Sample{Up: false})
		}
	}
}

func (m *PathModel) View() string { return clampFrame(m.render(), m.width, m.height) }

func (m *PathModel) render() string {
	var b strings.Builder
	if m.editing {
		b.WriteString(cHead.Render("  path to: ") + m.input + cCyan.Render("▏") + "\n")
		b.WriteString(cDim.Render("  enter walk it   esc cancel   — or press h on a row in Hosts or Conns") + "\n\n")
		if m.target == "" {
			b.WriteString(cDim.Render("  The hops to a destination, re-walked every second, with each hop's loss and\n" +
				"  latency over time — and whether the path carries full-size packets.\n"))
			return b.String()
		}
	}
	title := cTitle.Render("  path ") + cCyan.Render(m.target)
	if m.ip != "" && m.ip != m.target {
		title += cDim.Render(" (" + m.ip + ")")
	}
	status := fmt.Sprintf("round %d · %s", m.rounds, time.Since(m.started).Truncate(time.Second))
	b.WriteString(title + cDim.Render("   "+status) + "\n\n")
	if m.err != nil {
		b.WriteString("  " + cRed.Render("✗ "+m.err.Error()) + "\n")
		return b.String()
	}
	if m.rounds == 0 {
		doing := "  walking…"
		if m.ip == "" {
			doing = "  looking the name up…"
		}
		b.WriteString(cDim.Render(doing) + "\n")
		return b.String()
	}

	const fixed = 2 + 3 + 1 + 34 + 1 + 5 + 1 + 9 + 1 + 9 + 1 + 9 + 1
	histW := m.width - fixed - 1
	if histW < 0 {
		histW = 0
	}
	hostW := 34
	if m.width < 100 {
		hostW = 22
		histW += 12
	}
	head := "  " + pad("#", 3) + " " + pad("HOST", hostW) + " " + pad("LOSS", 5) + " " +
		pad("LAST", 9) + " " + pad("AVG", 9) + " " + pad("WORST", 9)
	if histW >= 8 {
		head += " " + "HISTORY"
	}
	b.WriteString(cHead.Render(head) + "\n")
	destLoss := 100.0
	if d := m.hops[m.maxTTL]; d != nil {
		destLoss = d.hist.lossPct(0)
	}
	var cosmetic []int // hops whose loss does not carry through to the end
	for ttl := 1; ttl <= m.maxTTL; ttl++ {
		ph := m.hops[ttl]
		if ph == nil {
			continue
		}
		host := hopCell(ph.name, ph.ip, hostW)
		if host == "" {
			host = cDim.Render("* no answer")
		}
		loss := ph.hist.lossPct(0)
		lossStr := fmt.Sprintf("%3.0f%%", loss)
		switch {
		case ph.n == 0:
			lossStr = cDim.Render(pad("  —", 5))
		case ttl < m.maxTTL && loss > destLoss+5:
			// Loss here that the destination does not share is the router
			// rationing its own ICMP replies, not dropping traffic through it.
			lossStr = cDim.Render(pad(lossStr, 5))
			cosmetic = append(cosmetic, ttl)
		case loss == 0:
			lossStr = cGreen.Render(pad(lossStr, 5))
		case loss < 10:
			lossStr = cYellow.Render(pad(lossStr, 5))
		default:
			lossStr = cRed.Render(pad(lossStr, 5))
		}
		last, avg, worst := "—", "—", "—"
		if s, ok := ph.hist.last(); ok && s.Up {
			last = fmtRTT(s.RTT)
		}
		if ph.n > 0 {
			avg, worst = fmtRTT(ph.sum/time.Duration(ph.n)), fmtRTT(ph.worst)
		}
		row := "  " + pad(fmt.Sprint(ttl), 3) + " " + pad(host, hostW) + " " + lossStr + " " +
			pad(last, 9) + " " + pad(avg, 9) + " " + pad(worst, 9)
		if histW >= 8 {
			cells := ph.hist.samples
			if len(cells) > histW {
				cells = cells[len(cells)-histW:]
			}
			var sp strings.Builder
			for _, c := range cells {
				sp.WriteString(heatCell(c))
			}
			row += " " + sp.String()
		}
		b.WriteString(row + "\n")
	}
	b.WriteString("\n")
	if d := m.hops[m.maxTTL]; d != nil {
		switch {
		case d.n == 0:
			b.WriteString("  " + cRed.Render("✗") + " " + cRed.Render("the last hop has not answered a single probe") +
				cDim.Render(" — packets stop here, or it ignores ICMP: try narc why on it") + "\n")
		case destLoss >= 5:
			b.WriteString("  " + cRed.Render("✗") + " " + cRed.Render(fmt.Sprintf("%.0f%% of probes to the destination are lost", destLoss)) +
				cDim.Render(" — real loss: the first hop showing it is where to look") + "\n")
		case len(cosmetic) > 0:
			hops := make([]string, len(cosmetic))
			for i, t := range cosmetic {
				hops[i] = fmt.Sprint(t)
			}
			msg := fmt.Sprintf("loss at hop %s does not carry through to the destination — that router is rate-limiting its own replies, not dropping your traffic",
				strings.Join(hops, ", "))
			for i, line := range wrapText(msg, m.width-6) {
				lead := "    "
				if i == 0 {
					lead = "  " + cGreen.Render("✓") + " "
				}
				b.WriteString(lead + cDim.Render(line) + "\n")
			}
		default:
			b.WriteString("  " + cGreen.Render("✓") + " " + cDim.Render("no loss to the destination") + "\n")
		}
	}
	if m.mtu != nil && m.mtu.Probed {
		mark, st := cGreen.Render("✓"), cDim
		switch {
		case m.mtu.Blackhole:
			mark, st = cRed.Render("✗"), cRed
		case m.mtu.Measured > 0 && m.mtu.Measured < m.mtu.Ceiling:
			mark, st = cYellow.Render("⚠"), cYellow
		}
		for i, line := range wrapText(m.mtu.Detail, m.width-10) {
			lead := "        "
			if i == 0 {
				lead = "  " + mark + " " + cHead.Render("MTU ")
			}
			b.WriteString(lead + st.Render(line) + "\n")
		}
	}
	b.WriteString("\n" + cDim.Render("  e change target   m re-measure MTU"))
	return b.String()
}

func fmtRTT(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return fmt.Sprintf("%dµs", d.Microseconds())
	case d < 10*time.Millisecond:
		return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond))
	}
	return fmt.Sprintf("%.0fms", float64(d)/float64(time.Millisecond))
}

// hopCell is a hop's HOST cell: "name (address)" when it fits, else the
// name alone — a router's name says whose network it is, which a cut-off
// "mu-in-f100.1e100.net (2a00:1450:4…" no longer did (TUI-10) — and the
// address alone when there is no name. The address is in `narc path`'s
// output either way.
func hopCell(name, ip string, w int) string {
	switch {
	case name == "":
		return ip
	case ansi.StringWidth(name)+3+ansi.StringWidth(ip) <= w:
		return name + " (" + ip + ")"
	}
	return name
}
