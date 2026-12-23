package tui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/hostdetail"
	"github.com/Andrea-Hasanllari/narc/internal/plain"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/snapshot"
)

const (
	wSvPort  = 6
	wSvProto = 6
	wSvState = 8
	wSvName  = 15
	wSvProd  = 18
)

var sparkLevels = []rune("▁▂▃▄▅▆▇█")

func (m *Model) detailView() string {
	var h scan.Host
	if i, ok := m.byIP[m.detailIP]; ok {
		h = m.hosts[i]
	} else {
		h.IP = m.detailIP
	}

	var b strings.Builder
	status := cGreen.Render("done " + m.detailElapsed.Truncate(100*time.Millisecond).String())
	if m.detailLoading {
		status = cYellow.Render(fmt.Sprintf("probing… %s", time.Since(m.detailStart).Truncate(100*time.Millisecond)))
	}
	title := cTitle.Render("narc") + cDim.Render(" · host ") + cCyan.Render(m.detailIP)
	b.WriteString(title + "   " + status)
	b.WriteString("\n\n")

	b.WriteString(m.detailIdentitySection(h))
	b.WriteString("\n")
	b.WriteString(m.detailLatencySection())
	b.WriteString("\n")
	b.WriteString(m.detailServicesSection())
	b.WriteString("\n")
	b.WriteString(m.detailCertsSection())
	b.WriteString("\n")
	b.WriteString(m.detailOSSection())
	b.WriteString("\n")
	b.WriteString(m.detailDiffSection(h))
	b.WriteString("\n")

	b.WriteString(cDim.Render("q quit   esc/enter back   r refresh   v versions   o os-fingerprint"))
	return b.String()
}

func (m *Model) detailIdentitySection(h scan.Host) string {
	host := h.Hostname
	if host == "" {
		host = "—"
	}
	mac := h.MAC
	if mac == "" {
		mac = "—"
	} else if h.Vendor != "" {
		mac += cDim.Render("  " + h.Vendor)
	}
	icmp := cDim.Render("no")
	if h.ICMP {
		icmp = cGreen.Render(fmt.Sprintf("yes  %s", rttString(h.RTT, 10*time.Microsecond)))
	}
	var b strings.Builder
	b.WriteString(cHead.Render(pad("IP", 9)) + pad(h.IP, 22) + cHead.Render(pad("MAC", 6)) + mac + "\n")
	b.WriteString(cHead.Render(pad("Hostname", 9)) + pad(host, 22) + cHead.Render(pad("ICMP", 6)) + icmp + "\n")
	return b.String()
}

// detailSparkWidth leaves room for the indent and for the widest suffix the
// line can carry ("  loss 100%  now 1.2345s"), so the reading at the end is
// never the part that falls off the screen.
func (m *Model) detailSparkWidth() int {
	w := m.width - 2 - 28
	if w < 10 {
		w = 10
	}
	if w > histCap {
		w = histCap
	}
	return w
}

func (m *Model) detailLatencySection() string {
	var b strings.Builder
	w := m.detailSparkWidth()
	b.WriteString(cHead.Render(fmt.Sprintf("LATENCY (last %ds)", w)) + "\n")
	if m.detailHist == nil || len(m.detailHist.samples) == 0 {
		b.WriteString(cDim.Render("  collecting…") + "\n")
		return b.String()
	}
	line := sparkline(m.detailHist.samples, w)
	loss := m.detailHist.lossPct(w)
	last, _ := m.detailHist.last()
	rtt := "—"
	if last.Up {
		rtt = rttString(last.RTT, 100*time.Microsecond)
	}
	lossStr := fmt.Sprintf("%.0f%%", loss)
	if loss > 0 {
		lossStr = cRed.Render(lossStr)
	} else {
		lossStr = cGreen.Render(lossStr)
	}
	b.WriteString("  " + line + fmt.Sprintf("  loss %s  now %s\n", lossStr, rtt))
	return b.String()
}

// sparkline renders ping samples as a block-height line scaled to the
// observed max RTT in the window; a down sample renders as a red ✗.
func sparkline(samples []scan.Sample, width int) string {
	if len(samples) > width {
		samples = samples[len(samples)-width:]
	}
	var maxRTT time.Duration
	for _, s := range samples {
		if s.Up && s.RTT > maxRTT {
			maxRTT = s.RTT
		}
	}
	var b strings.Builder
	for i := 0; i < width-len(samples); i++ {
		b.WriteString(cDim.Render("·"))
	}
	for _, s := range samples {
		if !s.Up {
			b.WriteString(cRed.Render("✗"))
			continue
		}
		lvl := 0
		if maxRTT > 0 {
			lvl = int(float64(s.RTT) / float64(maxRTT) * float64(len(sparkLevels)-1))
			if lvl >= len(sparkLevels) {
				lvl = len(sparkLevels) - 1
			}
		}
		style := cGreen
		switch {
		case s.RTT >= 50*time.Millisecond:
			style = cOrange
		case s.RTT >= 10*time.Millisecond:
			style = cYellow
		}
		b.WriteString(style.Render(string(sparkLevels[lvl])))
	}
	return b.String()
}

func (m *Model) detailServicesSection() string {
	var b strings.Builder
	label := "SERVICES"
	if r := m.detailReport; r != nil {
		switch {
		case m.detailDeep && m.detailLoading:
			label += cDim.Render("  (running nmap -sV…)")
		case r.DeepScanned:
			label += cDim.Render("  (narc probe + nmap -sV)")
		case r.NmapAvailable:
			label += cDim.Render("  (narc probe · v for nmap versions)")
		default:
			label += cDim.Render("  (narc probe)")
		}
	}
	b.WriteString(cHead.Render(label) + "\n")

	if m.detailReport == nil {
		b.WriteString(cDim.Render("  probing…") + "\n")
		return b.String()
	}
	svcs := m.detailReport.Services
	if len(svcs) == 0 {
		b.WriteString(cDim.Render("  no open ports to probe") + "\n")
		return b.String()
	}
	head := strings.Join([]string{
		pad("PORT", wSvPort), pad("PROTO", wSvProto), pad("STATE", wSvState),
		pad("SERVICE", wSvName), pad("PRODUCT", wSvProd), "VERSION",
	}, " ")
	b.WriteString(cDim.Render("  "+head) + "\n")

	const max = 14
	for i, s := range svcs {
		if i >= max {
			b.WriteString(cDim.Render(fmt.Sprintf("  … %d more", len(svcs)-max)) + "\n")
			break
		}
		state := s.State
		stStyle := cDim
		if state == "open" {
			stStyle = cGreen
		}
		name, product, version := orDash(s.Name), orDash(s.Product), orDash(s.Version)
		row := strings.Join([]string{
			pad(strconv.Itoa(s.Port), wSvPort), pad(s.Proto, wSvProto),
			stStyle.Render(pad(state, wSvState)),
			pad(name, wSvName), pad(product, wSvProd), version,
		}, " ")
		b.WriteString("  " + row + "\n")
		if s.Banner != "" {
			b.WriteString(cDim.Render("      banner: "+truncate(s.Banner, 70)) + "\n")
		}
	}
	return b.String()
}

func (m *Model) detailCertsSection() string {
	var b strings.Builder
	b.WriteString(cHead.Render("TLS CERTIFICATES") + "\n")
	if m.detailReport == nil {
		b.WriteString(cDim.Render("  probing…") + "\n")
		return b.String()
	}
	certs := m.detailReport.Certs
	if len(certs) == 0 {
		b.WriteString(cDim.Render("  no TLS found on any open port") + "\n")
		return b.String()
	}
	head := strings.Join([]string{
		pad("PORT", wSvPort), pad("SUBJECT", 24), pad("ISSUER", 24), pad("EXPIRES", 12), "DAYS",
	}, " ")
	b.WriteString(cDim.Render("  "+head) + "\n")
	for _, c := range certs {
		days := c.DaysLeft()
		daysStr := strconv.Itoa(days)
		switch {
		case days < 0:
			daysStr = cRed.Render("EXPIRED")
		case days < 7:
			daysStr = cRed.Render(daysStr)
		case days < 30:
			daysStr = cYellow.Render(daysStr)
		default:
			daysStr = cGreen.Render(daysStr)
		}
		self := ""
		if c.SelfSigned {
			self = cYellow.Render(" self-signed")
		}
		row := strings.Join([]string{
			pad(strconv.Itoa(c.Port), wSvPort),
			pad(truncate(c.Subject, 23), 24),
			pad(truncate(c.Issuer, 23), 24),
			pad(c.NotAfter.Format("2006-01-02"), 12),
			daysStr,
		}, " ")
		b.WriteString("  " + row + self + "\n")
	}
	return b.String()
}

func (m *Model) detailOSSection() string {
	var b strings.Builder
	b.WriteString(cHead.Render("OS FINGERPRINT") + "\n")
	switch {
	case m.detailOSLoading:
		b.WriteString(cDim.Render("  fingerprinting… (nmap -O, up to 30s)") + "\n")
	case m.detailOSErr != nil:
		b.WriteString(cRed.Render("  "+m.detailOSErr.Error()) + "\n")
	case len(m.detailOS) > 0:
		parts := make([]string, 0, len(m.detailOS))
		for _, match := range top(m.detailOS, 3) {
			parts = append(parts, fmt.Sprintf("%s (%d%%)", match.Name, match.Accuracy))
		}
		b.WriteString("  " + strings.Join(parts, cDim.Render("  ·  ")) + "\n")
	default:
		b.WriteString(cDim.Render("  press 'o' to fingerprint (needs root, nmap -O, ~10-30s)") + "\n")
	}
	return b.String()
}

func top(m []hostdetail.OSMatch, n int) []hostdetail.OSMatch {
	if len(m) > n {
		return m[:n]
	}
	return m
}

func (m *Model) detailDiffSection(h scan.Host) string {
	var b strings.Builder
	b.WriteString(cHead.Render("CHANGES") + "\n")
	lines := snapshot.HostDiff(m.prev, m.detailIP, h)
	if len(lines) == 0 {
		b.WriteString(cDim.Render("  no previous snapshot") + "\n")
		return b.String()
	}
	for _, l := range lines {
		style := cDim
		switch {
		case strings.HasPrefix(l, "+"):
			style = cGreen
		case strings.HasPrefix(l, "-"):
			style = cRed
		case strings.Contains(l, "changed") || strings.Contains(l, "stopped"):
			style = cYellow
		}
		b.WriteString("  " + style.Render(l) + "\n")
	}
	return b.String()
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func truncate(s string, n int) string {
	if n <= 0 {
		return "" // a column without room; plain.Cut takes 0 as "no limit"
	}
	return plain.Cut(s, n)
}
