package why

import (
	"strings"
	"testing"

	"github.com/Andrea-Hasanllari/narc/internal/db"
	"github.com/Andrea-Hasanllari/narc/internal/path"
)

// F96: only hidden sessions were mentioned.
func TestEveryGapIsMentioned(t *testing.T) {
	rep := &db.Report{Engine: db.Postgres, NotChecked: []db.Gap{
		{What: "sessions", Why: "hidden", Fix: "GRANT x", Blind: true},
		{What: "the latest changes", Why: "cut off"},
	}}
	all := gapNotes(rep, true)
	if len(all) != 2 || all[0].Remedy != "GRANT x" || !strings.Contains(all[1].Title, "not checked: the latest changes (cut off)") {
		t.Errorf("%+v", all)
	}
	if rest := gapNotes(rep, false); len(rest) != 1 || !strings.Contains(rest[0].Title, "cut off") {
		t.Errorf("without the hidden sessions: %+v", rest)
	}
}

func TestTheReasonForAnUnmeasuredMTUIsTheRealOne(t *testing.T) {
	const noSocket = "no ICMP socket"
	if got := mtuUnread(nil, false); got != noSocket {
		t.Errorf("got %q", got)
	}
	for _, err := range []error{path.ErrNoEcho, path.ErrLossy, errProbeFailed} {
		if got := mtuUnread(err, true); got == noSocket || got == "" {
			t.Errorf("%v: %q", err, got)
		}
	}
}
