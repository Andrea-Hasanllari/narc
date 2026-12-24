package why

import (
	"strings"
	"testing"
)

// F142: narc's own limit ended the lookup, and it said that no server answered.
func TestAnUnfinishedLookupIsNoVerdict(t *testing.T) {
	for _, s := range []dnsServers{
		{},
		{all: []string{"192.0.2.1"}},
		{silent: []string{"192.0.2.1"}, all: []string{"192.0.2.1", "192.0.2.2"}},
	} {
		r := &Report{Target: "db", Layers: []Layer{unfinishedLookup("db", s)}}
		culprit, said := verdict(r)
		if culprit != "" || r.ExitCode() != exitUnknown {
			t.Errorf("%v: exit %d, culprit %q", s, r.ExitCode(), culprit)
		}
		for _, server := range s.silent {
			if !strings.Contains(said, server) || strings.Contains(said, "nothing here is a sign") {
				t.Errorf("%v: %s", s, said)
			}
		}
	}
}

// F148: a slow lookup used up the time, and the port that nobody had checked was
// "nothing is down".
func TestAWarningDoesNotHideWhatWasNotChecked(t *testing.T) {
	r := &Report{Target: "web:81", ranOut: true, Layers: []Layer{
		resolved("web", "192.0.2.1", slowLookup),
		{Name: LayerL3, Status: OK},
		{Name: LayerL4, Status: Skipped, Detail: cutDetail},
	}}
	if _, said := verdict(r); !strings.Contains(said, LayerL4) || strings.Contains(said, "is down") {
		t.Errorf("the port was not checked: %s", said)
	}
	r = &Report{Target: "web:81", Layers: []Layer{resolved("web", "192.0.2.1", slowLookup), {Name: LayerL4, Status: OK}}}
	if _, said := verdict(r); strings.Contains(said, "could not check") {
		t.Errorf("everything was checked: %s", said)
	}
}
