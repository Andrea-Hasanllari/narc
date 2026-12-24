package cmd

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Andrea-Hasanllari/narc/internal/db"
	"github.com/Andrea-Hasanllari/narc/internal/tui"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// DB implements `narc db <engine> <conn>`: a read-only database-health one-shot.
func DB(args []string) error {
	fs := flag.NewFlagSet("db", flag.ContinueOnError)
	var (
		jsonOut    = fs.Bool("json", false, "print JSON to stdout instead of a table")
		timeout    = fs.Duration("timeout", 10*time.Second, "connect + collect timeout")
		idleTxn    = fs.Duration("idle-txn", 60*time.Second, "flag idle-in-transaction older than this")
		longQuery  = fs.Duration("long-query", 60*time.Second, "flag queries running longer than this")
		replLag    = fs.Duration("repl-lag", 30*time.Second, "flag replication lag worse than this")
		allSession = fs.Bool("all", false, "show every session, not just flagged ones")
		watch      = fs.Bool("watch", false, "live auto-refreshing TUI panel instead of a one-shot")
		watchShort = fs.Bool("w", false, "alias for --watch")
		interval   = fs.Duration("interval", 2*time.Second, "refresh interval in --watch mode")
		dsnFile    = fs.String("dsn-file", "", "read the connection string from this file (\"-\" for stdin)")
	)
	fs.Usage = func() {
		fmt.Fprintf(helpOut, "usage: narc db <pg|mysql|mssql> [conn] [flags]\n\n"+
			"The connection string is read from, in order of preference:\n"+
			"  --dsn-file <path>   a file, or \"-\" for stdin\n"+
			"  $NARC_DSN           an environment variable\n"+
			"  the <conn> argument — visible in `ps aux` to every user on this host,\n"+
			"                        and saved to your shell history\n\n"+
			"e.g.  export NARC_DSN='postgres://user:pass@host:5432/dbname?sslmode=require'\n"+
			"      narc db pg\n\n"+
			"or, without the password ever reaching argv, the environment or a file:\n"+
			"      read -rs DSN && printf %%s \"$DSN\" | narc db pg --dsn-file -\n\n"+
			"exit status: 0 no red flags · 1 worth knowing · 2 sessions are blocked, or it refused narc\n"+
			"             69 no verdict: this user may not see the other sessions\n\nflags:\n")
		printFlags(fs)
	}

	// Peel the two leading positionals (engine, conn) then parse flags.
	var positional []string
	rest := args
	for {
		if err := parseFlags(fs, rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(positional) < 1 {
		fs.Usage()
		return usagef("need an engine (pg|mysql|mssql)")
	}

	if len(positional) > 2 {
		// Counted, not quoted: one of them may hold a password.
		return usagef("an engine and one connection string, and got %d arguments", len(positional))
	}
	engine, err := db.ParseEngine(positional[0])
	if err != nil {
		return UsageError{err}
	}
	// Before resolving a DSN or opening anything: a command line that can't be
	// honoured should fail on the command line, not after it has read a
	// credential file and dialled a database.
	if *watch || *watchShort {
		if err := rejectIgnoredFlags(fs, "--watch", map[string]string{
			"json": "the panel is an interactive TUI; run `narc db " + positional[0] + " --json` for a one-shot report",
		}); err != nil {
			return err
		}
	}
	conn, err := resolveDSN(positional, *dsnFile)
	if err != nil {
		return err
	}

	opts := db.DefaultOptions()
	opts.IdleTxnThreshold = *idleTxn
	opts.LongQueryThreshold = *longQuery
	opts.ReplLagThreshold = *replLag

	if *watch || *watchShort {
		// --all has an obvious reading here: start on the panel's show-every-
		// session view rather than flagged-only. `a` still toggles it.
		return runDBLive(engine, conn, opts, *interval, *timeout, *allSession)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	c, err := db.Open(ctx, engine, conn, opts)
	if err != nil {
		// A database that refuses the connection is a verdict on the database,
		// as it is in doctor, so it is said here and exits 2. An error narc
		// can't read is narc's failure, and main reports it as one.
		if _, understood := db.ExplainConnect(err, conn); understood {
			fmt.Fprintf(os.Stderr, "narc db: %v\n", connectError(err, conn))
			return ExitError{Code: 2}
		}
		return connectError(err, conn)
	}
	defer c.Close()

	report, err := c.Collect(ctx)
	if err != nil {
		return err
	}

	if *jsonOut {
		if err := dbJSON.write(report); err != nil {
			return err
		}
	} else {
		printReport(report, *allSession)
	}
	if code := dbExitCode(report); code != 0 {
		return ExitError{Code: code}
	}
	return nil
}

// dbExitCode is doctor's reading of the same report: sessions stopped behind a
// lock are broken now, anything else flagged is worth knowing.
func dbExitCode(r *db.Report) int {
	if len(r.Blocking) > 0 {
		return 2
	}
	if len(r.Flags) > 0 {
		return 1
	}
	for _, s := range r.Sessions {
		if len(s.Flags) > 0 {
			return 1
		}
	}
	if r.Blind() {
		return ExitFailed // nothing found, but narc wasn't shown the sessions
	}
	return 0
}

// resolveDSN finds the connection string, preferring the sources that don't leak
// it. A DSN in argv is readable by every user on the host via `ps aux` and lands
// in shell history, so it stays supported — narc shouldn't break anyone's
// muscle memory mid-incident — but it warns.
func resolveDSN(positional []string, dsnFile string) (string, error) {
	switch {
	case dsnFile == "-":
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", fmt.Errorf("reading connection string from stdin: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	case dsnFile != "":
		b, err := os.ReadFile(dsnFile)
		if err != nil {
			return "", fmt.Errorf("reading --dsn-file: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	if v := os.Getenv("NARC_DSN"); v != "" {
		return v, nil
	}
	if len(positional) >= 2 {
		fmt.Fprintln(os.Stderr,
			"narc: warning — a connection string in argv is visible to every user on this\n"+
				"      host (ps aux) and is saved in your shell history. Prefer $NARC_DSN\n"+
				"      or --dsn-file; see `narc db` for a no-echo stdin recipe.")
		return positional[1], nil
	}
	return "", usagef("no connection string: pass --dsn-file, set $NARC_DSN, or give it as an argument")
}

// runDBLive opens the collector once and drives the live Bubble Tea panel,
// which re-collects on its own interval until the user quits.
func runDBLive(engine db.Engine, conn string, opts db.Options, interval, timeout time.Duration, showAll bool) error {
	if !stdoutIsTTY() {
		return needTTY("db --watch", "drop --watch for a one-shot report, or add --json")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	c, err := db.Open(ctx, engine, conn, opts)
	cancel() // the connect timeout shouldn't outlive Open; collects carry their own.
	if err != nil {
		return connectError(err, conn)
	}
	defer c.Close()

	model := tui.NewDBModel(engine, c, interval, timeout)
	model.SetShowAll(showAll)
	p := tea.NewProgram(model, tea.WithAltScreen())
	_, err = p.Run()
	return err
}

func printReport(r *db.Report, all bool) {
	fmt.Printf("%s  %s  up %s\n", r.Engine, r.Server, dur(r.Uptime))
	fmt.Printf("%s\n", r.Version)
	var rows []db.Session
	flagged := 0
	for _, s := range r.Sessions {
		if len(s.Flags) > 0 {
			flagged++
		}
		if all || len(s.Flags) > 0 {
			rows = append(rows, s)
		}
	}
	switch {
	case len(r.Flags) == 0 && flagged > 0:
		// "no red flags" above a flagged session contradicted itself, as it
		// did in conns (7afca71).
		fmt.Printf("\n⚠ no server-wide problem, but %s flagged — listed below\n", words.Count(flagged, "session"))
	case len(r.Flags) == 0 && r.Blind():
		fmt.Println("\n? no verdict: the server hides other users' sessions from this one")
	case len(r.Flags) == 0:
		fmt.Println("\n✓ no red flags")
	default:
		fmt.Println("\n⚠ " + join(r.Flags, "  ·  "))
	}

	if n := r.MomentaryWaits; n > 0 {
		fmt.Printf("  %s waiting on a lock, none for as long as a second: a busy database, not a blocked one\n", words.Count(n, "session"))
	}
	if len(rows) == 0 {
		// An empty table under "no red flags" says nothing twice (BUG-09).
		if n := len(r.Sessions); n > 0 && !all && !r.Blind() {
			fmt.Printf("  %s, none flagged · --all lists them\n", words.Count(n, "session"))
		}
	} else {
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "\nPID\tUSER\tDB\tSTATE\tXACT\tQUERY\tWAIT\tFLAGS\tSQL")
		for _, s := range rows {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				s.PID, dash(s.User), dash(s.DB), dash(s.State),
				dur(s.XactAge), dur(s.QueryAge), dash(s.Wait), join(s.Flags, ","), dash(s.Query))
		}
		tw.Flush()
	}

	if len(r.Blocking) > 0 {
		fmt.Println("\nblocking chains:")
		for _, b := range r.Blocking {
			// Same as the panel (⑱): say what the blocker is whenever it isn't an
			// ordinary session, so a bare PID with no query isn't the whole story.
			who := strconv.Itoa(b.BlockerPID)
			if b.BlockerType != "" && b.BlockerType != "client backend" {
				who += " (" + b.BlockerType + ")"
			}
			fmt.Printf("  %s blocks %d\n", who, b.BlockedPID)
			fmt.Printf("    holder : %s\n", dash(b.Blocker))
			fmt.Printf("    waiter : %s\n", dash(b.Blocked))
		}
	}

	if len(r.Prepared) > 0 {
		fmt.Println("\nprepared (2PC) transactions:")
		for _, x := range r.Prepared {
			fmt.Printf("  %s  owner=%s db=%s  age=%s\n", x.GID, dash(x.Owner), dash(x.DB), dur(x.Age))
		}
	}

	if len(r.Replicas) > 0 {
		fmt.Println("\nreplication:")
		for _, rep := range r.Replicas {
			behind := "—"
			if rep.LagBytesKnown {
				behind = bytesH(rep.LagBytes)
			}
			fmt.Printf("  %s [%s]  lag=%s / %s\n", dash(rep.App), dash(rep.State), behind, dur(rep.LagTime))
		}
	}

	if len(r.IdleSlots) > 0 {
		fmt.Println("\nreplication slots with nothing connected:")
		for _, s := range r.IdleSlots {
			fmt.Printf("  %s [%s, %s]  keeps %s of WAL\n", s.Name, s.Type, dash(s.WALStatus), bytesH(s.KeepsWAL))
		}
	}

	if len(r.NotChecked) > 0 {
		fmt.Println("\nnot checked:")
		for _, g := range r.NotChecked {
			fmt.Printf("  %s\n    why: %s\n", g.What, g.Why)
			if g.Fix != "" {
				fmt.Printf("    fix: %s\n", g.Fix)
			}
		}
	}
}

func dur(d time.Duration) string {
	if d <= 0 {
		return "—"
	}
	if d < time.Minute {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}

func dash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func join(ss []string, sep string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += sep
		}
		out += s
	}
	return out
}

func bytesH(b int64) string {
	const u = 1024
	if b < u {
		return fmt.Sprintf("%dB", b)
	}
	div, exp := int64(u), 0
	for n := b / u; n >= u; n /= u {
		div *= u
		exp++
	}
	return fmt.Sprintf("%.1f%cB", float64(b)/float64(div), "KMGTPE"[exp])
}

// connectError says which layer refused the connection and what to do (F56),
// or passes the driver's error through when narc doesn't recognise it.
func connectError(err error, conn string) error {
	f, ok := db.ExplainConnect(err, conn)
	if !ok {
		return err
	}
	// main prints "narc db: "; the remedy and the driver's words go on indented lines.
	return fmt.Errorf("can't connect: %s\n      → %s\n      %s",
		f.What, f.Fix, dDim.Render("("+f.Detail+")"))
}
