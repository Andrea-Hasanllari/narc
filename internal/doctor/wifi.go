package doctor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/wifi"
)

// checkWiFi judges each associated Wi-Fi link (DOC-CHK-06). For most laptops
// the radio is the first hop, and a weak signal is the most common reason
// "the network is slow" — while every check above it reports health, because
// packets do get through, just slowly and after many tries.
func checkWiFi(ctx context.Context, r *Report, _ Options) {
	ifaces := wifi.Wireless()
	if len(ifaces) == 0 {
		return // no radio: nothing to judge, and nothing worth saying
	}
	before := map[string]wifi.Link{}
	for _, i := range ifaces {
		l, err := wifi.Read(i)
		switch {
		case errors.Is(err, wifi.ErrNotAssociated):
			if i == r.Iface {
				r.skip("Wi-Fi %s carries the default route but is not associated with an access point", i)
			}
		case err != nil:
			r.skip("Wi-Fi %s: %v", i, err)
		default:
			before[i] = l
		}
	}
	if len(before) == 0 {
		return
	}
	// Retries since association mix in every bad minute of the last hours;
	// what matters is now, so they are read again across the same window the
	// TCP counters use.
	select {
	case <-ctx.Done():
	case <-time.After(sampleWindow):
	}
	for i, b := range before {
		a, err := wifi.Read(i)
		if err != nil {
			a = b
		}
		f, ok := judgeWiFi(b, a)
		r.add(f...)
		if ok != "" {
			r.ok("%s", ok)
		}
	}
}

// Thresholds. The signal ones are the industry's usual reading of dBm. The
// retry one is set high on purpose: Wi-Fi resends routinely, and a healthy
// 5 GHz link on the machine this was written on retried 27% of its frames
// since association. Not yet tuned against a real interference incident.
const (
	weakSignal   = -75
	slowRateMbps = 12
	highRetryPct = 50
	minFrames    = 100
)

func judgeWiFi(before, after wifi.Link) (findings []Finding, ok string) {
	sig := after.Signal()
	frames := uint64(0)
	if after.TxPackets >= before.TxPackets {
		frames = uint64(after.TxPackets - before.TxPackets)
	}
	retries := uint64(0)
	if after.TxRetries >= before.TxRetries {
		retries = uint64(after.TxRetries - before.TxRetries)
	}

	parts := []string{fmt.Sprintf("%d dBm (%s)", sig, wifi.Quality(sig))}
	if after.TxMbps > 0 {
		parts = append(parts, fmt.Sprintf("%s Mbit/s up", trimRate(after.TxMbps)))
	}
	if b := after.Band(); b != "" {
		parts = append(parts, b)
	}
	if after.TxPackets > 0 {
		parts = append(parts, fmt.Sprintf("%.0f%% retried since joining", ratio(uint64(after.TxRetries), uint64(after.TxPackets))))
	}
	summary := strings.Join(parts, " · ")

	if sig != 0 && sig <= weakSignal {
		remedy := "move closer to the access point or out from behind walls and metal; if it offers another band, try it"
		if after.Band() == "2.4 GHz" {
			remedy = "move closer to the access point; 2.4 GHz reaches further than 5 GHz, so this is already the long-range band — the AP may simply be too far"
		}
		findings = append(findings, NewFinding(Warning, "link",
			fmt.Sprintf("Wi-Fi signal on %s is %s (%d dBm) — expect slowness and dropouts", after.Iface, wifi.Quality(sig), sig),
			remedy).WithDetail("%s", summary))
	}
	if after.TxMbps > 0 && after.TxMbps < slowRateMbps {
		findings = append(findings, NewFinding(Warning, "link",
			fmt.Sprintf("Wi-Fi on %s has negotiated down to %s Mbit/s", after.Iface, trimRate(after.TxMbps)),
			"the radio fell back to its slowest rates, which it does on a weak or noisy link — fix the signal first").
			WithDetail("%s", summary))
	}
	if frames >= minFrames {
		if pct := ratio(retries, frames); pct >= highRetryPct {
			findings = append(findings, NewFinding(Warning, "link",
				fmt.Sprintf("%.0f%% of Wi-Fi frames on %s needed resending in the last %s", pct, after.Iface, sampleWindow),
				"interference or a crowded channel: change the access point's channel (or band), and keep it away from microwaves and other APs").
				WithDetail("%d of %d frames; %s", retries, frames, summary))
		}
	}
	if len(findings) > 0 {
		return findings, ""
	}
	return nil, fmt.Sprintf("Wi-Fi %s: %s", after.Iface, summary)
}

func trimRate(m float64) string {
	if m == float64(int(m)) {
		return fmt.Sprintf("%d", int(m))
	}
	return fmt.Sprintf("%.1f", m)
}
