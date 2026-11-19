package tui

import (
	"context"
	"sort"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// histCap is the most samples kept per host. At the 1s monitor cadence this is
// the longest window the heatmap can ever show; the view trims to fit width.
const histCap = 300

// hostHist is a capped, time-ordered buffer of a single host's ping samples,
// oldest first. It backs one heatmap row and its rolling loss/RTT stats.
type hostHist struct {
	samples []scan.Sample
}

func (h *hostHist) add(s scan.Sample) {
	h.samples = append(h.samples, s)
	if len(h.samples) > histCap {
		h.samples = h.samples[len(h.samples)-histCap:]
	}
}

// everUp reports whether any sample in the history answered.
func (h *hostHist) everUp() bool {
	for _, s := range h.samples {
		if s.Up {
			return true
		}
	}
	return false
}

func (h *hostHist) last() (scan.Sample, bool) {
	if len(h.samples) == 0 {
		return scan.Sample{}, false
	}
	return h.samples[len(h.samples)-1], true
}

// lossPct is the percentage of down samples over the most recent window samples.
func (h *hostHist) lossPct(window int) float64 {
	s := h.samples
	if window > 0 && window < len(s) {
		s = s[len(s)-window:]
	}
	if len(s) == 0 {
		return 0
	}
	down := 0
	for _, x := range s {
		if !x.Up {
			down++
		}
	}
	return float64(down) / float64(len(s)) * 100
}

// startWatch begins live monitoring of the currently-alive hosts. No-op if a
// sweep is still running or nothing is alive.
func (m *Model) startWatch() {
	alive := aliveOnly(m.hosts)
	if len(alive) == 0 {
		return
	}
	sort.SliceStable(alive, func(a, b int) bool { return ipLess(alive[a].IP, alive[b].IP) })

	ips := make([]string, len(alive))
	m.hist = make(map[string]*hostHist, len(alive))
	for i, h := range alive {
		ips[i] = h.IP
		m.hist[h.IP] = &hostHist{}
	}

	ctx, cancel := context.WithCancel(context.Background())
	mon := &scan.Monitor{IPs: ips, Interval: time.Second, Opts: m.opts}
	m.watchCancel = cancel
	m.samples = mon.Run(ctx)
	m.watchHosts = alive
	m.watching = true
	m.watchStart = time.Now()
	m.wcur = cursor{}
}

func (m *Model) stopWatch() {
	if m.watchCancel != nil {
		m.watchCancel()
		m.watchCancel = nil
	}
	m.watching = false
}

func waitForSample(ch <-chan scan.Sample) tea.Cmd {
	return func() tea.Msg {
		s, ok := <-ch
		if !ok {
			return watchClosedMsg{}
		}
		return sampleMsg(s)
	}
}
