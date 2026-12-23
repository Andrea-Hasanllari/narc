package tui

import (
	"testing"

	"github.com/Andrea-Hasanllari/narc/internal/hostdetail"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/why"
)

// F115: the answer about one host appeared under the next one's name.
func TestALateDetailIsNotShownForTheNextHost(t *testing.T) {
	m := &Model{opts: scan.DefaultOptions(), byIP: map[string]int{}}
	m.startDetail(scan.Host{IP: "127.0.0.1", Alive: true})
	old := m.detailCtx
	m.stopDetail()
	m.startDetail(scan.Host{IP: "127.0.0.2", Alive: true})
	defer m.stopDetail()

	m.Update(detailMsg{old, &hostdetail.Report{IP: "127.0.0.1"}})
	m.Update(detailOSMsg{ctx: old, matches: []hostdetail.OSMatch{{Name: "first"}}})
	if m.detailReport != nil || m.detailOS != nil || !m.detailLoading {
		t.Errorf("shown under %s: %+v, %+v", m.detailIP, m.detailReport, m.detailOS)
	}
	m.Update(detailMsg{m.detailCtx, &hostdetail.Report{IP: "127.0.0.2"}})
	if m.detailReport == nil {
		t.Error("the right answer was dropped")
	}
}

func TestALateVerdictIsNotShownForTheNextWalk(t *testing.T) {
	first, second := &WhyModel{target: "one.example"}, &WhyModel{target: "two.example"}
	late := &why.Report{Target: "one.example"}
	second.Update(whyProgressMsg{first, why.Progress{Target: "one.example"}})
	second.Update(whyDoneMsg{first, late})
	if second.report != nil || second.p.Target != "" {
		t.Errorf("shown under %s: %+v", second.target, second.report)
	}
	if _, again := second.Update(whySpinMsg{first}); again != nil {
		t.Error("the closed walk's spinner goes on in the new one")
	}
	second.Update(whyDoneMsg{second, late})
	if second.report == nil {
		t.Error("the right verdict was dropped")
	}
}
