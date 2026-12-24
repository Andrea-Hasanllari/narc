package db

import (
	"errors"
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

// F141: a MariaDB connection with a name of its own. Rows as 11.8 gives them.
func TestAStoppedNamedConnectionOfMariaDB(t *testing.T) {
	r := &Report{}
	r.addMySQLReplica(map[string]string{"Connection_name": "east", "Master_Host": "db1.example",
		"Slave_IO_Running": "Yes", "Slave_SQL_Running": "No", "Seconds_Behind_Master": ""})
	if len(r.Flags) != 1 || !strings.Contains(r.Flags[0], "connection east") {
		t.Fatalf("flags %q", r.Flags)
	}
	if fix := r.remedies[r.Flags[0]]; !strings.Contains(fix, "START SLAVE 'east';") {
		t.Errorf("remedy %q", fix)
	}
}

func TestTheGrantIsTheOneTheServerAsksFor(t *testing.T) {
	for refusal, want := range map[string]string{
		"Error 1227 (42000): Access denied; you need (at least one of) the SLAVE MONITOR privilege(s) for this operation":             "SLAVE MONITOR",
		"Error 1227 (42000): Access denied; you need (at least one of) the SUPER, REPLICATION CLIENT privilege(s) for this operation": "REPLICATION CLIENT",
	} {
		if got := replicationGrant(errors.New(refusal)); got != want {
			t.Errorf("%s: %s", refusal, got)
		}
	}
}

// F157: "0 bytes behind" about a replica that stands still.
func TestMySQLDoesNotClaimALagInBytes(t *testing.T) {
	r := &Report{}
	r.addMySQLReplica(map[string]string{"Replica_IO_Running": "Yes", "Replica_SQL_Running": "No"})
	r.addReplica(ReplicaState{App: "a PostgreSQL one"}, 0, false)
	if r.Replicas[0].LagBytesKnown || !r.Replicas[1].LagBytesKnown {
		t.Errorf("got %+v", r.Replicas)
	}
}
