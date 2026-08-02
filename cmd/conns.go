package cmd

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"text/tabwriter"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/tui"
)

// Conns implements `narc conns`: a read-only socket/connection inspector that
// attributes each socket to its owning process and flags the pathological
// states (CLOSE_WAIT pileups, TIME_WAIT/ephemeral pressure, SYN storms). It
// prints remediation commands — it never runs them.
func Conns(args []string) error {
	fs := flag.NewFlagSet("conns", flag.ContinueOnError)
	// Defaults come from DefaultOptions so the flag help and the engine can't
	// drift apart — they used to be typed out twice.
	def := conns.DefaultOptions()
	var (
		jsonOut    = fs.Bool("json", false, "print JSON to stdout instead of a table")
		flagged    = fs.Bool("flagged", false, "show only sockets narc flagged as anomalous")
		listen     = fs.Bool("listen", false, "include LISTEN sockets")
		udp        = fs.Bool("udp", false, "include UDP sockets")
		timeout    = fs.Duration("timeout", 5*time.Second, "collect timeout")
		cw         = fs.Int("close-wait", def.CloseWait, "flag a process with at least this many CLOSE_WAIT sockets (socket leak)")
		tw         = fs.Int("time-wait", def.TimeWait, "flag at least this many total TIME_WAIT sockets (ephemeral-port pressure)")
		ss         = fs.Int("syn-sent", def.SynSent, "flag a process with at least this many SYN_SENT sockets (path to the peer broken)")
		sr         = fs.Int("syn-recv", def.SynRecv, "flag at least this many total SYN_RECV sockets (accept backlog stall or SYN flood)")
		hog        = fs.Int("socket-hog", def.SocketHog, "flag a process holding at least this many sockets (fd/pool leak)")
		watch      = fs.Bool("watch", false, "live auto-refreshing TUI panel instead of a one-shot")
		watchShort = fs.Bool("w", false, "alias for --watch")
		interval   = fs.Duration("interval", 2*time.Second, "refresh interval in --watch mode")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: narc conns [flags]   (--watch for a live panel)\n\n"+
			"Read-only. narc reports and prints remediation commands; it never kills\n"+
			"a socket or restarts a service.\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	for _, t := range []struct {
		name string
		v    int
	}{{"close-wait", *cw}, {"time-wait", *tw}, {"syn-sent", *ss}, {"syn-recv", *sr}, {"socket-hog", *hog}} {
		if err := atLeastOne(t.name, t.v); err != nil {
			return err
		}
	}

	opts := def
	opts.IncludeListen = *listen
	opts.IncludeUDP = *udp
	opts.CloseWait = *cw
	opts.TimeWait = *tw
	opts.SynSent = *ss
	opts.SynRecv = *sr
	opts.SocketHog = *hog

	c, err := conns.Local(opts)
	if err != nil {
		return err
	}
	defer c.Close()

	if *watch || *watchShort {
		if err := rejectIgnoredFlags(fs, "--watch", map[string]string{
			"json": "the panel is an interactive TUI; run `narc conns --json` for a one-shot report",
		}); err != nil {
			return err
		}
		model := tui.NewConnsModel(c, *interval, *timeout)
		// --flagged has an obvious reading here: start on the panel's
		// flagged-only view. `a` still toggles it.
		model.SetFlaggedOnly(*flagged)
		p := tea.NewProgram(model, tea.WithAltScreen())
		_, err = p.Run()
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	report, err := c.Collect(ctx)
	if err != nil {
		return err
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	printConns(report, *flagged)
	return nil
}

func printConns(r *conns.Report, flaggedOnly bool) {
	fmt.Printf("%s  %d sockets  %s\n", dash(r.Host), len(r.Sockets), r.CollectedAt.Format("15:04:05"))
	if len(r.Flags) == 0 {
		fmt.Println("\n✓ no red flags")
	} else {
		fmt.Println("\n⚠ " + join(r.Flags, "\n⚠ "))
	}

	socks := make([]conns.Socket, 0, len(r.Sockets))
	for _, s := range r.Sockets {
		if flaggedOnly && len(s.Flags) == 0 {
			continue
		}
		socks = append(socks, s)
	}
	// Flagged sockets first, then by process, then local port — the anomalies
	// are what you came to see.
	sort.SliceStable(socks, func(i, j int) bool {
		fi, fj := len(socks[i].Flags) > 0, len(socks[j].Flags) > 0
		if fi != fj {
			return fi
		}
		if socks[i].Process != socks[j].Process {
			return socks[i].Process < socks[j].Process
		}
		return socks[i].LocalPort < socks[j].LocalPort
	})

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "\nPROTO\tLOCAL\tREMOTE\tSTATE\tPID\tPROCESS\tRXQ\tTXQ\tFLAGS")
	for _, s := range socks {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n",
			s.Proto, hostPort(s.LocalAddr, s.LocalPort), hostPort(s.RemoteAddr, s.RemotePort),
			s.State, pidStr(s.PID), dash(s.Process), s.RxQueue, s.TxQueue, join(s.Flags, ","))
	}
	tw.Flush()

	if len(r.Pressure) > 0 {
		fmt.Println("\nprocesses under pressure:")
		for _, p := range r.Pressure {
			fmt.Printf("  %s(%d)  %d sockets  [%s]\n", dash(p.Process), p.PID, p.Total, join(p.Flags, ","))
			if p.Remedy != "" {
				fmt.Printf("    → %s\n", p.Remedy)
			}
		}
	}
}

func hostPort(ip string, port int) string {
	if ip == "" && port == 0 {
		return "-"
	}
	if port == 0 {
		return ip
	}
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

func pidStr(pid int) string {
	if pid == 0 {
		return "-"
	}
	return strconv.Itoa(pid)
}
