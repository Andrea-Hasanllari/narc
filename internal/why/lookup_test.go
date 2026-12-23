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
