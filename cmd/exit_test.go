package cmd

import (
	"testing"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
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
		// F78: nothing flagged because nothing was shown is not a clean bill.
		{"other sessions hidden", db.Report{NotChecked: []db.Gap{{Blind: true}}}, ExitFailed},
		{"hidden, but one is seen blocked", db.Report{NotChecked: []db.Gap{{Blind: true}}, Flags: []string{"1 blocking edge"}, Blocking: []db.BlockingChain{{BlockerPID: 1, BlockedPID: 2}}}, 2},
		{"replication not readable", db.Report{NotChecked: []db.Gap{{What: "replication"}}}, 0},
	} {
		if got := dbExitCode(&tc.r); got != tc.want {
			t.Errorf("%s: exit %d, want %d", tc.name, got, tc.want)
		}
	}
}

// F71: `narc conns` exited 0 over its own red flags.
func TestConnsExitCode(t *testing.T) {
	dead := func(peers ...string) (r conns.Report) {
		for _, p := range peers {
			r.Sockets = append(r.Sockets, conns.Socket{RemoteAddr: p, Flags: []string{"dead-peer"}})
		}
		return r
	}
	for _, tc := range []struct {
		name string
		r    conns.Report
		want int
	}{
		{"healthy", conns.Report{Sockets: []conns.Socket{{State: "ESTABLISHED"}}}, 0},
		{"port pressure", conns.Report{Flags: []string{"time-wait: 3000 sockets"}}, 1},
		{"many sockets", conns.Report{Pressure: []conns.ProcPressure{{Flags: []string{"socket-hog"}}}}, 1},
		{"a leak", conns.Report{Pressure: []conns.ProcPressure{{Flags: []string{"socket-hog", "close-wait-pileup"}}}}, 2},
		{"one half-open peer", dead("192.0.2.1", "192.0.2.2", "192.0.2.3"), 1},
		{"a peer that went away", dead("192.0.2.1", "192.0.2.1", "192.0.2.1"), 2},
	} {
		if got := connsExitCode(&tc.r); got != tc.want {
			t.Errorf("%s: exit %d, want %d", tc.name, got, tc.want)
		}
	}
}
