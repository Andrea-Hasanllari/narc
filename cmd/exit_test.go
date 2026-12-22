package cmd

import (
	"testing"

	"github.com/Andrea-Hasanllari/narc/internal/db"
)

// F68: `narc db` always exited 0, whatever it printed.
func TestDBExitCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		r    db.Report
		want int
	}{
		{"healthy", db.Report{Sessions: []db.Session{{PID: 1}}}, 0},
		{"a server-wide flag", db.Report{Flags: []string{"1 idle-in-transaction"}}, 1},
		{"a flagged session and no server-wide flag", db.Report{Sessions: []db.Session{{Flags: []string{"idle-in-txn"}}}}, 1},
		{"blocked sessions", db.Report{Flags: []string{"1 blocking edge"}, Blocking: []db.BlockingChain{{BlockerPID: 1, BlockedPID: 2}}}, 2},
	} {
		if got := dbExitCode(&tc.r); got != tc.want {
			t.Errorf("%s: exit %d, want %d", tc.name, got, tc.want)
		}
	}
}
