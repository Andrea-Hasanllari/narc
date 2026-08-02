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
	m.detailing = true
	m.detailIP = h.IP
	m.detailReport = nil
	m.detailLoading = true
	m.detailStart = time.Now()
	m.detailOS = nil
	m.detailOSErr = nil
	m.detailOSLoading = false
	m.detailOSDone = false
	m.selected = 0

	ctx, cancel := context.WithCancel(context.Background())
	m.detailCancel = cancel

	m.detailHist = &hostHist{}
	monCtx, monCancel := context.WithCancel(context.Background())
	m.detailMonCancel = monCancel
	mon := &scan.Monitor{IPs: []string{h.IP}, Interval: time.Second, Opts: m.opts}
	m.detailSamples = mon.Run(monCtx)

	ports := append([]int(nil), h.OpenPorts...)
	return tea.Batch(fetchDetail(ctx, h.IP, ports), waitForDetailSample(m.detailSamples))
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
	m.detailing = false
}

func fetchDetail(ctx context.Context, ip string, ports []int) tea.Cmd {
	return func() tea.Msg {
		r := hostdetail.Probe(ctx, ip, ports, hostdetail.Options{})
		return detailMsg(r)
	}
}

func fetchOS(ctx context.Context, ip string) tea.Cmd {
	return func() tea.Msg {
		matches, err := hostdetail.FingerprintOS(ctx, ip)
		return detailOSMsg{matches: matches, err: err}
	}
}

func waitForDetailSample(ch <-chan scan.Sample) tea.Cmd {
	return func() tea.Msg {
		s, ok := <-ch
		if !ok {
			return detailMonClosedMsg{}
		}
		return detailSampleMsg(s)
	}
}
