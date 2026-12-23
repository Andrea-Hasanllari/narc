package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"
)

// fakeDB answers every query with the same rows and then ends with err.
type fakeDB struct {
	cols []string
	rows [][]driver.Value
	err  error
}

func (f fakeDB) Connect(context.Context) (driver.Conn, error) { return f, nil }
func (f fakeDB) Driver() driver.Driver                        { return nil }
func (f fakeDB) Prepare(string) (driver.Stmt, error)          { return nil, errors.New("not used") }
func (f fakeDB) Begin() (driver.Tx, error)                    { return nil, errors.New("not used") }
func (f fakeDB) Close() error                                 { return nil }
func (f fakeDB) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &fakeRows{f: f}, nil
}

type fakeRows struct {
	f fakeDB
	n int
}

func (r *fakeRows) Columns() []string { return r.f.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.n == len(r.f.rows) {
		if r.f.err != nil {
			return r.f.err
		}
		return io.EOF
	}
	copy(dest, r.f.rows[r.n])
	r.n++
	return nil
}

// F113: a result that broke off half way was reported as complete.
func TestAReadThatBreaksOffIsNotChecked(t *testing.T) {
	cut := fakeDB{err: errors.New("connection lost")}
	badType := fakeDB{cols: []string{"a", "b", "c", "d"}, rows: [][]driver.Value{{"x", "y", "z", "w"}}}
	for name, f := range map[string]fakeDB{"cut off": cut, "unreadable row": badType} {
		conn := sql.OpenDB(f)
		defer conn.Close()
		my, ms := &myCollector{db: conn}, &msCollector{db: conn}
		reads := map[string]func(context.Context, *Report){
			"mysql prepared": my.collectPrepared, "mssql prepared": ms.collectPrepared, "mssql replication": ms.collectReplication,
		}
		if name == "cut off" { // any row of text is readable here
			reads["mysql replication"] = my.collectReplication
		}
		for what, read := range reads {
			r := &Report{}
			if read(context.Background(), r); len(r.NotChecked) != 1 {
				t.Errorf("%s, %s: %d gaps", what, name, len(r.NotChecked))
			}
		}
	}
}

func TestEveryReplicationChannelIsRead(t *testing.T) {
	conn := sql.OpenDB(fakeDB{
		cols: []string{"Source_Host", "Channel_Name", "Replica_IO_Running", "Replica_SQL_Running"},
		rows: [][]driver.Value{{"db1.example", "a", "Yes", "Yes"}, {"db2.example", "b", "Yes", "No"}},
	})
	defer conn.Close()
	r := &Report{}
	(&myCollector{db: conn}).collectReplication(context.Background(), r)
	if len(r.Replicas) != 2 || len(r.Flags) != 1 || !strings.Contains(r.Flags[0], "db2.example (channel b)") {
		t.Errorf("replicas %+v, flags %q", r.Replicas, r.Flags)
	}
}
