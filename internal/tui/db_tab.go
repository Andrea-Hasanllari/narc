package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Andrea-Hasanllari/narc/internal/db"
)

const (
	dbTabInterval = 2 * time.Second
	dbTabTimeout  = 10 * time.Second
)

// DBTab is the `db --watch` panel as a tab of the console, on the database
// $NARC_DSN names.
//
// A console is left open for days, and the database in it may be the thing that
// is in trouble, so the tab is careful with it in three ways. It connects when
// it is first opened, not at launch. It reads only while it is on screen. And
// it never retries a failed connection by itself: with a wrong password that is
// how an account gets locked, by the tool that came to help.
type DBTab struct {
	dsn     string
	engine  db.Engine
	connect func(context.Context) (db.Collector, error)

	panel   *DBModel // nil until the first connection
	coll    db.Collector
	opening bool
	visible bool
	failure []string // why there is no connection: what, fix, the driver's words

	width, height int
}

type dbOpenedMsg struct {
	coll db.Collector
	err  error
}

// NewDBTab prepares the tab for a connection string, which may be empty.
func NewDBTab(dsn string) *DBTab {
	t := &DBTab{dsn: dsn}
	if dsn == "" {
		return t
	}
	engine, err := db.ParseEngine(db.EngineFromDSN(dsn))
	if err != nil {
		t.failure = []string{"narc can't tell the engine from $NARC_DSN",
			"start it with postgres://, mysql:// or sqlserver://"}
		return t
	}
	t.engine = engine
	t.connect = func(ctx context.Context) (db.Collector, error) {
		return db.Open(ctx, engine, dsn, db.DefaultOptions())
	}
	return t
}

// Show is called when the tab comes on screen, and connects the first time.
func (t *DBTab) Show() tea.Cmd {
	t.visible = true
	if t.coll == nil && t.failure == nil {
		return t.open()
	}
	return nil
}

func (t *DBTab) Hide() { t.visible = false }

func (t *DBTab) open() tea.Cmd {
	if t.connect == nil || t.opening {
		return nil
	}
	t.opening, t.failure = true, nil
	connect := t.connect
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), dbTabTimeout)
		defer cancel()
		c, err := connect(ctx)
		return dbOpenedMsg{c, err}
	}
}

// Close ends the session. A read still in flight owns the connection; the
// server sees that one go when narc exits.
func (t *DBTab) Close() {
	if t.coll != nil && !t.panel.collecting {
		t.coll.Close()
	}
	t.coll = nil
}

// Target is the server, for `y` and `h`.
func (t *DBTab) Target() (string, int, bool) {
	host, port, ok := db.ServerAddr(t.dsn)
	return host, port, ok && host != ""
}

func (t *DBTab) Init() tea.Cmd { return nil }

func (t *DBTab) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		t.width, t.height = msg.Width, msg.Height
	case dbOpenedMsg:
		return t, t.opened(msg)
	case dbTickMsg:
		// The panel's own loop is one tick, one read, one tick. Off screen or
		// disconnected, the tick goes round without the read.
		if t.panel != nil && (!t.visible || t.coll == nil) {
			return t, dbTick(t.panel.interval)
		}
	case tea.KeyMsg:
		if msg.String() == "r" && t.disconnected() {
			t.Close()
			return t, t.open()
		}
	}
	if t.panel == nil {
		return t, nil
	}
	_, cmd := t.panel.Update(msg)
	return t, cmd
}

// disconnected reports whether `r` should connect rather than refresh: there is
// no session, or the last read on it failed. A database that restarted leaves a
// dead session behind, and refreshing that one can never work.
func (t *DBTab) disconnected() bool {
	if t.opening {
		return false
	}
	return t.coll == nil || (t.panel.err != nil && !t.panel.collecting)
}

func (t *DBTab) opened(msg dbOpenedMsg) tea.Cmd {
	t.opening = false
	if msg.err != nil {
		t.failure = []string{msg.err.Error()}
		if f, ok := db.ExplainConnect(msg.err, t.dsn); ok {
			t.failure = []string{f.What, f.Fix, f.Detail}
		}
		return nil
	}
	t.coll = msg.coll
	if t.panel != nil { // reconnected: the panel's loop is still going round
		t.panel.coll, t.panel.err = msg.coll, nil
		return nil
	}
	t.panel = NewDBModel(t.engine, msg.coll, dbTabInterval, dbTabTimeout)
	t.panel.Update(tea.WindowSizeMsg{Width: t.width, Height: t.height})
	return t.panel.Init()
}

func (t *DBTab) View() string { return clampFrame(t.render(), t.width, t.height) }

func (t *DBTab) render() string {
	var b strings.Builder
	para := func(style func(...string) string, indent, s string) {
		for _, line := range wrapText(s, t.width-len(indent)-1) {
			b.WriteString(indent + style(line) + "\n")
		}
	}
	switch {
	case t.opening:
		return cDim.Render(fmt.Sprintf("  connecting to the %s in $NARC_DSN…", t.engine))
	case t.failure != nil:
		para(cRed.Render, "  ", "✗ "+t.failure[0])
		if len(t.failure) > 1 {
			para(cCyan.Render, "    ", "→ "+t.failure[1])
		}
		if len(t.failure) > 2 {
			para(cDim.Render, "    ", "("+t.failure[2]+")")
		}
		if t.connect != nil {
			b.WriteString("\n" + cDim.Render("  r try again   y why, layer by layer"))
		}
		return b.String()
	case t.dsn == "":
		b.WriteString(cDim.Render("  no database to look at: $NARC_DSN is not set") + "\n\n")
		b.WriteString("  " + cCyan.Render("export NARC_DSN='postgres://user:pass@host:5432/db'") + cDim.Render("   then start narc again") + "\n\n")
		para(cDim.Render, "  ", "This tab then shows who is blocking whom, idle transactions, long queries and replication lag, "+
			"read-only. Doctor checks the same database.")
		return b.String()
	case t.panel == nil:
		return cDim.Render("  not connected   r connect")
	}
	if t.panel.err != nil {
		return t.panel.View() + "\n" + cDim.Render("  the last read failed   r reconnect")
	}
	return t.panel.View()
}
