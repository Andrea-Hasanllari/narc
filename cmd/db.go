package cmd

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"narc/internal/db"
	"narc/internal/tui"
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
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: narc db <pg|mysql|mssql|oracle> <conn> [flags]\n\n"+
			"conn is a driver-native connection string, e.g.\n"+
			"  postgres://user:pass@host:5432/dbname?sslmode=disable\n\nflags:\n")
		fs.PrintDefaults()
	}

	// Peel the two leading positionals (engine, conn) then parse flags.
	var positional []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(positional) < 2 {
		fs.Usage()
		return fmt.Errorf("need an engine and a connection string")
	}

	engine, err := db.ParseEngine(positional[0])
	if err != nil {
		return err
	}
	conn := positional[1]

	opts := db.DefaultOptions()
	opts.IdleTxnThreshold = *idleTxn
	opts.LongQueryThreshold = *longQuery
	opts.ReplLagThreshold = *replLag

	if *watch || *watchShort {
		return runDBLive(engine, conn, opts, *interval, *timeout)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	c, err := db.Open(ctx, engine, conn, opts)
	if err != nil {
		return err
	}
	defer c.Close()

	report, err := c.Collect(ctx)
	if err != nil {
		return err
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	printReport(report, *allSession)
	return nil
}

// runDBLive opens the collector once and drives the live Bubble Tea panel,
// which re-collects on its own interval until the user quits.
func runDBLive(engine db.Engine, conn string, opts db.Options, interval, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	c, err := db.Open(ctx, engine, conn, opts)
	cancel() // the connect timeout shouldn't outlive Open; collects carry their own.
	if err != nil {
		return err
	}
	defer c.Close()

	model := tui.NewDBModel(engine, c, interval, timeout)
	p := tea.NewProgram(model, tea.WithAltScreen())
	_, err = p.Run()
	return err
}

func printReport(r *db.Report, all bool) {
	fmt.Printf("%s  %s  up %s\n", r.Engine, r.Server, dur(r.Uptime))
	fmt.Printf("%s\n", r.Version)
	if len(r.Flags) == 0 {
		fmt.Println("\n✓ no red flags")
	} else {
		fmt.Println("\n⚠ " + join(r.Flags, "  ·  "))
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "\nPID\tUSER\tDB\tSTATE\tXACT\tQUERY\tWAIT\tFLAGS\tSQL")
	for _, s := range r.Sessions {
		if !all && len(s.Flags) == 0 {
			continue
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			s.PID, dash(s.User), dash(s.DB), dash(s.State),
			dur(s.XactAge), dur(s.QueryAge), dash(s.Wait), join(s.Flags, ","), dash(s.Query))
	}
	tw.Flush()

	if len(r.Blocking) > 0 {
		fmt.Println("\nblocking chains:")
		for _, b := range r.Blocking {
			fmt.Printf("  %d blocks %d\n", b.BlockerPID, b.BlockedPID)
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
			fmt.Printf("  %s [%s]  lag=%s / %s\n", dash(rep.App), dash(rep.State),
				bytesH(rep.LagBytes), dur(rep.LagTime))
		}
	}
}

func dur(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	if d < time.Minute {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}

func dash(s string) string {
	if s == "" {
		return "-"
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
