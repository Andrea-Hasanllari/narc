package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/Andrea-Hasanllari/narc/internal/doctor"
)

// F80: the title bar said healthy while the report under it listed gaps.
func TestTitleBarCountsWhatWasNotChecked(t *testing.T) {
	for skipped, want := range map[string]string{"": "✓ healthy", "database: hidden": "1 not checked"} {
		a := testApp(120, 40)
		r := &doctor.Report{}
		if skipped != "" {
			r.Skipped = []string{skipped}
		}
		a.doctor.Update(doctorReportMsg{r})
		out := ansi.Strip(a.View())
		if !strings.Contains(out, want) || (skipped != "" && strings.Contains(out, "healthy")) {
			t.Errorf("skipped %q: want %q in\n%s", skipped, want, out)
		}
	}
}
