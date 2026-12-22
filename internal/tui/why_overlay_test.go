package tui

import (
	"strings"
	"testing"

	"github.com/Andrea-Hasanllari/narc/internal/why"
)

// TUI-09: a layer's detail is the explanation; at 80 columns it wraps under
// itself instead of ending in "…".
func TestWhyOverlayWrapsDetail(t *testing.T) {
	detail := "in date for 66 more days, issuer \"Example ECC Intermediate CA\" · the server's default " +
		"certificate (no SNI is sent for an address), and it is not for this address"
	m := NewWhyModel("192.0.2.1", 443, "")
	m.width, m.height = 80, 34
	m.report = &why.Report{Layers: []why.Layer{
		{Name: why.LayerTLS, Status: why.OK, Subject: "router.example", Detail: detail},
	}, Verdict: "fine"}
	out := m.render()
	if strings.Contains(out, "…") {
		t.Errorf("detail truncated:\n%s", out)
	}
	flat := strings.Join(strings.Fields(out), " ")
	if !strings.Contains(flat, detail) {
		t.Errorf("detail not shown whole:\n%s", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if w := len([]rune(l)); w > 80 {
			t.Errorf("line is %d wide: %q", w, l)
		}
	}
}
