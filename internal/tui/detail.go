package tui

import (
	"context"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Andrea-Hasanllari/narc/internal/hostdetail"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// startDetail opens the drilldown for h: an nmap/banner service probe + TLS
// cert check on its already-known open ports, plus a dedicated single-host
// ping monitor to back the latency sparkline. Returns the commands to kick
// both off.
func (m *Model) startDetail(h scan.Host) tea.Cmd {
	m.stopDetail() // `r` starts over, and the probes of before would go on (F136)
	m.detailing = true
	m.detailIP = h.IP
	m.detailReport = nil
	m.detailLoading = true
	m.detailStart = time.Now()
	m.detailOS = nil
	m.detailOSErr = nil
	m.detailOSLoading = false
	m.detailOSDone = false

	ctx, cancel := context.WithCancel(context.Background())
	m.detailCtx, m.detailCancel = ctx, cancel

	m.detailHist = &hostHist{}
	monCtx, monCancel := context.WithCancel(context.Background())
	m.detailMonCancel = monCancel
	mon := &scan.Monitor{IPs: []string{h.IP}, Interval: time.Second, Opts: m.opts}
	m.detailSamples = mon.Run(monCtx)

	ports := append([]int(nil), h.OpenPorts...)
	m.detailDeep = false
	return tea.Batch(fetchDetail(ctx, h.IP, ports, false), waitForDetailSample(monCtx, m.detailSamples))
}

func (m *Model) stopDetail() {
	if m.detailCancel != nil {
		m.detailCancel()
		m.detailCancel = nil
	}
	if m.detailMonCancel != nil {
		m.detailMonCancel()
		m.detailMonCancel = nil
	}
	if m.detailOSCancel != nil {
		m.detailOSCancel()
		m.detailOSCancel = nil
	}
	m.detailing = false
}

// fetchDetail probes the host's open ports. deep adds nmap's version scan,
// which takes seconds; the drilldown opens on narc's own probe so there is
// something to read immediately, and `v` asks for the rest.
func fetchDetail(ctx context.Context, ip string, ports []int, deep bool) tea.Cmd {
	return func() tea.Msg {
		r := hostdetail.Probe(ctx, ip, ports, hostdetail.Options{Deep: deep})
		return detailMsg{ctx, r}
	}
}

func fetchOS(ctx context.Context, ip string) tea.Cmd {
	return func() tea.Msg {
		matches, err := hostdetail.FingerprintOS(ctx, ip)
		return detailOSMsg{ctx: ctx, matches: matches, err: err}
	}
}

func waitForDetailSample(ctx context.Context, ch <-chan scan.Sample) tea.Cmd {
	return func() tea.Msg {
		s, ok := <-ch
		if !ok {
			return detailMonClosedMsg{}
		}
		return detailSampleMsg{ctx, s}
	}
}
