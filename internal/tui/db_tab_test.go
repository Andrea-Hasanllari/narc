package tui

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/Andrea-Hasanllari/narc/internal/db"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

type fakeDB struct {
	reads, closed int
	err           error
}

func (f *fakeDB) Collect(context.Context) (*db.Report, error) {
	f.reads++
	if f.err != nil {
		return nil, f.err
	}
	return &db.Report{Server: "192.0.2.7:5432", Flags: []string{"1 blocking edge (1 session waiting)"},
		Sessions: []db.Session{{PID: 41, State: "active", Flags: []string{"blocked"}, Query: "update acct"}},
		Blocking: []db.BlockingChain{{BlockerPID: 40, BlockedPID: 41}}}, nil
}
func (f *fakeDB) Close() error { f.closed++; return nil }

// dbApp is a console whose DB tab connects to whatever connect returns.
func dbApp(w, h int, connect func(context.Context) (db.Collector, error)) *App {
	a := NewApp(doctor.Options{DSN: "postgres://u:hunter2@192.0.2.7:5432/x"}, 30*time.Second, nil, scan.DefaultOptions())
	a.db.connect = connect
	a.Update(tea.WindowSizeMsg{Width: w, Height: h})
	return a
}

// run feeds the result of one command back into the app, and returns what that
// asked for next.
func run(a *App, cmd tea.Cmd) tea.Cmd {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		var next []tea.Cmd
		for _, c := range batch {
			if n := run(a, c); n != nil {
				next = append(next, n)
			}
		}
		return tea.Batch(next...)
	}
	_, next := a.Update(msg)
	return next
}

func TestDBTabConnectsOnlyWhenOpenedAndReadsOnlyOnScreen(t *testing.T) {
	f, dials := &fakeDB{}, 0
	a := dbApp(120, 36, func(context.Context) (db.Collector, error) { dials++; return f, nil })
	a.db.Update(dbTickMsg{})
	if dials != 0 {
		t.Fatal("connected before the tab was opened")
	}
	_, cmd := a.Update(keyMsg("5"))
	run(a, run(a, cmd)) // connect, then the first read; its tick is not waited for
	if dials != 1 || f.reads != 1 {
		t.Fatalf("after opening: %d connections, %d reads", dials, f.reads)
	}
	v := ansi.Strip(a.View())
	for _, want := range []string{"5 DB", "192.0.2.7:5432", "40 blocks 41"} {
		if !strings.Contains(v, want) {
			t.Errorf("tab lacks %q:\n%s", want, v)
		}
	}

	a.Update(keyMsg("1"))
	a.db.Update(dbTickMsg{})
	if a.db.panel.collecting {
		t.Error("read the database from another tab")
	}
	a.Update(keyMsg("5"))
	a.db.Update(dbTickMsg{})
	if !a.db.panel.collecting || dials != 1 {
		t.Errorf("coming back: collecting=%v after %d connections", a.db.panel.collecting, dials)
	}
}

func TestDBTabNeverRetriesARefusedLoginByItself(t *testing.T) {
	dials := 0
	a := dbApp(120, 36, func(context.Context) (db.Collector, error) {
		dials++
		return nil, errors.New("FATAL: password authentication failed for user \"u\"")
	})
	_, cmd := a.Update(keyMsg("5"))
	run(a, cmd)
	v := ansi.Strip(a.View())
	if !strings.Contains(v, "refused the credentials") || !strings.Contains(v, "r try again") {
		t.Errorf("the failure is not explained:\n%s", v)
	}
	for _, k := range []string{"1", "5"} { // leaving and coming back is not asking again
		_, cmd = a.Update(keyMsg(k))
		run(a, cmd)
	}
	a.db.Update(dbTickMsg{})
	if dials != 1 {
		t.Fatalf("%d logins tried, want 1", dials)
	}
	_, cmd = a.Update(keyMsg("r"))
	run(a, cmd)
	if dials != 2 {
		t.Errorf("r did not try again: %d logins", dials)
	}
}

// A database that restarts leaves a dead session; r must replace it, and the
// panel's loop must go on as one loop.
func TestDBTabReconnects(t *testing.T) {
	first, second := &fakeDB{}, &fakeDB{}
	next := []*fakeDB{first, second}
	a := dbApp(120, 36, func(context.Context) (db.Collector, error) { c := next[0]; next = next[1:]; return c, nil })
	_, cmd := a.Update(keyMsg("5"))
	run(a, run(a, cmd))

	first.err = errors.New("unexpected EOF")
	_, cmd = a.db.Update(dbTickMsg{})
	a.Update(cmd())
	if v := ansi.Strip(a.View()); !strings.Contains(v, "r reconnect") {
		t.Errorf("no way back offered:\n%s", v)
	}
	_, cmd = a.Update(keyMsg("r"))
	run(a, cmd)
	if first.closed != 1 {
		t.Errorf("the dead session was closed %d times", first.closed)
	}
	_, cmd = a.db.Update(dbTickMsg{})
	a.Update(cmd())
	if second.reads != 1 || a.db.panel.err != nil {
		t.Errorf("after reconnecting: %d reads, err %v", second.reads, a.db.panel.err)
	}
}

type blindDB struct{ fakeDB }

func (*blindDB) Collect(context.Context) (*db.Report, error) {
	return &db.Report{Engine: db.MySQL, NotChecked: []db.Gap{{What: "lock waits", Why: "SELECT command denied", Blind: true,
		Fix: "GRANT PROCESS ON *.* TO 'narc'@'%'; GRANT SELECT, EXECUTE ON sys.* TO 'narc'@'%'; GRANT SELECT ON performance_schema.* TO 'narc'@'%';"}}}, nil
}

// F78: the panel's green tick said "no red flags" over rows it was not shown.
func TestDBTabSaysWhenSessionsAreHidden(t *testing.T) {
	for _, sz := range sizes {
		a := dbApp(sz.w, sz.h, func(context.Context) (db.Collector, error) { return &blindDB{}, nil })
		_, cmd := a.Update(keyMsg("5"))
		run(a, run(a, cmd))
		assertFits(t, a.View(), sz.w, sz.h)
		out := ansi.Strip(a.View())
		if strings.Contains(out, "no red flags") || strings.Contains(out, "no flagged sessions") || !strings.Contains(out, "no verdict") {
			t.Errorf("%dx%d: hidden sessions read as healthy:\n%s", sz.w, sz.h, out)
		}
	}
}

func TestDBTabFramesFit(t *testing.T) {
	for _, sz := range sizes {
		for _, connect := range []func(context.Context) (db.Collector, error){
			func(context.Context) (db.Collector, error) { return &fakeDB{}, nil },
			func(context.Context) (db.Collector, error) { return nil, errors.New("connection refused") },
		} {
			a := dbApp(sz.w, sz.h, connect)
			_, cmd := a.Update(keyMsg("5"))
			assertFits(t, a.View(), sz.w, sz.h) // connecting
			run(a, run(a, cmd))
			assertFits(t, a.View(), sz.w, sz.h)
		}
		a := testApp(sz.w, sz.h) // no $NARC_DSN
		a.Update(keyMsg("5"))
		assertFits(t, a.View(), sz.w, sz.h)
		if !strings.Contains(ansi.Strip(a.View()), "NARC_DSN") {
			t.Errorf("%dx%d: the empty tab does not say how to fill it", sz.w, sz.h)
		}
	}
}

type busyDB struct{ fakeDB }

func (*busyDB) Collect(context.Context) (*db.Report, error) {
	return &db.Report{Engine: db.Postgres, Flags: []string{"1 blocking edge"}, Sessions: []db.Session{{
		PID: 1234567, User: "application", DB: "production_main", State: "idle in transaction (aborted)", XactAge: 3 * time.Hour,
		QueryAge: 59 * time.Minute, Wait: "Lock:transactionid", Flags: []string{"idle-in-txn-aborted", "blocked"}, Query: "update orders set state = 'paid' where id = 7",
	}}}, nil
}

// F75: the two columns that say what is wrong were off the edge at 80 columns.
func TestDBPanelKeepsFlagsAndSQL(t *testing.T) {
	for _, sz := range sizes {
		a := dbApp(sz.w, sz.h, func(context.Context) (db.Collector, error) { return &busyDB{}, nil })
		_, cmd := a.Update(keyMsg("5"))
		run(a, run(a, cmd))
		assertFits(t, a.View(), sz.w, sz.h)
		out := ansi.Strip(a.View())
		for _, want := range []string{"1234567", "idle-in-txn-aborted,blocked", "update orde"} {
			if !strings.Contains(out, want) {
				t.Errorf("%dx%d: %q is missing:\n%s", sz.w, sz.h, want, out)
			}
		}
	}
}
