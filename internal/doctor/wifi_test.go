package doctor

import (
	"strings"
	"testing"

	"github.com/Andrea-Hasanllari/narc/internal/wifi"
)

func TestJudgeWiFi(t *testing.T) {
	// The link this was written on: fine, and 27% retried since joining.
	good := wifi.Link{Iface: "wlan0", SignalDBm: -68, AvgDBm: -66, TxMbps: 390, FreqMHz: 5180, TxPackets: 30643, TxRetries: 8384}
	f, ok := judgeWiFi(good, good)
	if len(f) != 0 || !strings.Contains(ok, "-66 dBm (good)") || !strings.Contains(ok, "390 Mbit/s up") || !strings.Contains(ok, "5 GHz") {
		t.Errorf("good link: findings %+v ok %q", f, ok)
	}

	weak := good
	weak.AvgDBm, weak.FreqMHz = -81, 2437
	f, _ = judgeWiFi(weak, weak)
	if len(f) != 1 || !strings.Contains(f[0].Title, "very weak (-81 dBm)") || !strings.Contains(f[0].Remedy, "2.4 GHz reaches further") {
		t.Errorf("weak 2.4 GHz: %+v", f)
	}

	slow := good
	slow.TxMbps = 6
	if f, _ = judgeWiFi(slow, slow); len(f) != 1 || !strings.Contains(f[0].Title, "6 Mbit/s") {
		t.Errorf("slow rate: %+v", f)
	}

	// Retries are judged on the window, not since association.
	after := good
	after.TxPackets += 200
	after.TxRetries += 150
	if f, _ = judgeWiFi(good, after); len(f) != 1 || !strings.Contains(f[0].Title, "75% of Wi-Fi frames") {
		t.Errorf("retry storm: %+v", f)
	}
	few := good
	few.TxPackets += 20
	few.TxRetries += 18
	if f, _ = judgeWiFi(good, few); len(f) != 0 {
		t.Errorf("18 of 20 frames is not evidence: %+v", f)
	}
}
