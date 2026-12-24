package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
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
	r.addReplica(ReplicaState{App: "a PostgreSQL one", LagBytesKnown: true}, 0, false)
	r.addReplica(ReplicaState{App: "one that PostgreSQL has no position of: a base backup"}, 0, true)
	if r.Replicas[0].LagBytesKnown || !r.Replicas[1].LagBytesKnown || r.Replicas[2].LagBytesKnown {
		t.Errorf("got %+v", r.Replicas)
	}
}

// oneAnswer is a server that knows a single statement.
type oneAnswer struct{ query string }

func (o oneAnswer) Connect(context.Context) (driver.Conn, error) { return o, nil }
func (o oneAnswer) Driver() driver.Driver                        { return nil }
func (o oneAnswer) Prepare(string) (driver.Stmt, error)          { return nil, driver.ErrSkip }
func (o oneAnswer) Close() error                                 { return nil }
func (o oneAnswer) Begin() (driver.Tx, error)                    { return nil, driver.ErrSkip }
func (o oneAnswer) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	if q != o.query {
		return nil, errors.New("You have an error in your SQL syntax")
	}
	return &oneRow{}, nil
}

type oneRow struct{ done bool }

func (*oneRow) Columns() []string { return []string{"Connection_name", "Slave_SQL_Running"} }
func (*oneRow) Close() error      { return nil }
func (r *oneRow) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done, dest[0], dest[1] = true, "reports", "No"
	return nil
}

// F141: MariaDB shows a named connection only in SHOW ALL SLAVES STATUS. The
// others are what MySQL knows, new and old.
func TestEveryServerIsAskedInItsOwnWords(t *testing.T) {
	for _, q := range []string{"SHOW ALL SLAVES STATUS", "SHOW REPLICA STATUS", "SHOW SLAVE STATUS"} {
		m := &myCollector{db: sql.OpenDB(oneAnswer{q})}
		got, err := m.replicaStatus(t.Context())
		if err != nil || len(got) != 1 || got[0]["Connection_name"] != "reports" {
			t.Errorf("%s: %v, %v", q, got, err)
		}
	}
}
