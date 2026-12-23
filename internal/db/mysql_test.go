package db

import (
	"strings"
	"testing"
	"time"
)

// A replica that stands still has no lag to report, and was called healthy.
func TestStoppedReplicationSaysWhy(t *testing.T) {
	for _, tc := range []struct {
		name string
		row  map[string]string
		want []string // none: it is running
	}{
		{"running", map[string]string{"Replica_IO_Running": "Yes", "Replica_SQL_Running": "Yes"}, nil},
		{"running, older names", map[string]string{"Slave_IO_Running": "Yes", "Slave_SQL_Running": "Yes"}, nil},
		{"stopped by hand", map[string]string{"Replica_IO_Running": "Yes", "Replica_SQL_Running": "No"}, []string{"not running", "SQL=No"}},
		{"stopped by an error", map[string]string{"Replica_IO_Running": "Yes", "Replica_SQL_Running": "No", "Last_SQL_Error": "Duplicate entry"}, []string{"Duplicate entry"}},
		{"can't reach its source", map[string]string{"Replica_IO_Running": "Connecting", "Replica_SQL_Running": "Yes", "Last_IO_Error": "error connecting"}, []string{"IO=Connecting", "error connecting"}},
	} {
		r := &Report{}
		r.addMySQLReplica(tc.row)
		if len(r.Replicas) != 1 || (len(r.Flags) > 0) != (tc.want != nil) {
			t.Errorf("%s: flags %q", tc.name, r.Flags)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(r.Flags[0], w) {
				t.Errorf("%s: %q does not say %q", tc.name, r.Flags[0], w)
			}
		}
	}
}

// An idle replication thread was "1 long-running query" on every healthy replica.
func TestReplicationThreadIsNotALongQuery(t *testing.T) {
	m := &myCollector{opts: DefaultOptions()}
	for user, want := range map[string]int{"system user": 0, "app": 1} {
		s := Session{PID: 12, User: user, State: "active", QueryAge: time.Hour}
		s.ifReplicationThread()
		r := &Report{Sessions: []Session{s}}
		m.flagSessions(r)
		if got := len(r.Sessions[0].Flags); got != want {
			t.Errorf("%s: flags %q", user, r.Sessions[0].Flags)
		}
	}
}
