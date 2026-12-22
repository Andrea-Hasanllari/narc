package cmd

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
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
		all        = fs.Bool("all", false, "list every socket instead of the per-process summary")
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
		fmt.Fprintf(helpOut, "usage: narc conns [flags]   (--watch for a live panel)\n\n"+
			"Read-only. narc reports and prints remediation commands; it never kills\n"+
			"a socket or restarts a service.\n\n"+
			"exit status: 0 no red flags · 1 worth knowing · 2 broken now: a leak, or a peer that is gone\n\nflags:\n")
		printFlags(fs)
	}
	if err := parseFlags(fs, args); err != nil {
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
			"all":  "the panel already lists every socket",
		}); err != nil {
			return err
		}
		if !stdoutIsTTY() {
			return needTTY("conns --watch", "drop --watch for a one-shot report, or add --json")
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
		if err := writeJSON("conns", report); err != nil {
			return err
		}
	} else {
		printConns(report, *flagged, *all)
	}
	if code := connsExitCode(report); code != 0 {
		return ExitError{Code: code}
	}
	return nil
}

// connsExitCode is doctor's reading of the same report: a leak, a peer that
// can't be reached and a host that took several connections with it are broken
// now; anything else flagged is worth knowing.
func connsExitCode(r *conns.Report) int {
	code := 0
	if len(r.Flags) > 0 {
		code = 1
	}
	dead := map[string]int{}
	for _, s := range r.Sockets {
		for _, f := range s.Flags {
			code = max(code, 1)
			if f == "dead-peer" {
				if dead[s.RemoteAddr]++; dead[s.RemoteAddr] >= 3 {
					return 2
				}
			}
		}
	}
	for _, p := range r.Pressure {
		for _, f := range p.Flags {
			switch f {
			case "close-wait-pileup", "syn-sent-storm", "syn-sent-local":
				return 2
			}
			code = max(code, 1)
		}
	}
	return code
}

// printConns prints the one-shot report.
//
// The default is a summary per process, not the socket list. The list is what
// this used to print, and on an ordinary machine it opened with fifty identical
// TIME_WAIT rows that belong to nobody — the least informative sockets on the
// host, sorted to the top because an empty process name sorts first. Who holds
// how many, in which states, toward whom, is the question the table was being
// read to answer, so that is now the answer; --all brings the rows back.
// Anything flagged is always listed in full either way.
func printConns(r *conns.Report, flaggedOnly, all bool) {
	fmt.Printf("%s  %d sockets  %s\n", dash(r.Host), len(r.Sockets), r.CollectedAt.Format("15:04:05"))
	flagged := 0
	for _, s := range r.Sockets {
		if len(s.Flags) > 0 {
			flagged++
		}
	}
	switch {
	case len(r.Flags) == 0 && flagged > 0:
		// No report-level flag, but a socket carries one: "no red flags"
		// above "1 flagged socket:" contradicted itself.
		fmt.Println("\n⚠ no host-wide problem, but a socket is flagged — listed below")
	case len(r.Flags) == 0:
		fmt.Println("\n✓ no red flags")
	default:
		fmt.Println("\n⚠ " + join(r.Flags, "\n⚠ "))
	}

	if !all {
		flaggedN := 0
		for _, s := range r.Sockets {
			if len(s.Flags) > 0 {
				flaggedN++
			}
		}
		if !flaggedOnly {
			printConnsSummary(r)
		}
		if flaggedN > 0 {
			fmt.Printf("\n%d flagged socket%s:\n", flaggedN, plural(flaggedN))
			printSocketTable(r.Sockets, true)
		}
		printPressure(r)
		if !flaggedOnly {
			fmt.Println("\nnarc conns --all lists every socket · --watch is the live panel")
		}
		return
	}
	printSocketTable(r.Sockets, flaggedOnly)
	printPressure(r)
}

func printConnsSummary(r *conns.Report) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "\nPROCESS\tPIDS\tSOCKETS\tSTATES\tTOP PEER\tFLAGGED")
	for _, a := range conns.ByApp(r.Sockets) {
		name := a.Name
		if name == "" {
			// TIME_WAIT sockets outlive their process, and without root another
			// user's sockets cannot be attributed. Both land here; say so
			// rather than print a dash that reads like a parsing failure.
			name = "(no owner)"
		} else if strings.HasSuffix(a.Unit, ".service") {
			// Only a service is named: it is the thing `systemctl restart`
			// takes. A session or app scope is where the process happens to
			// live, and printing it just widens the table.
			name += " [" + a.Unit + "]"
		}
		flagged := ""
		if a.Flagged > 0 {
			flagged = strconv.Itoa(a.Flagged)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n",
			name, pidList(a.PIDs, 2), a.Total, countsCSV(a.States, 3), topCount(a.Peers), flagged)
	}
	tw.Flush()
}

// pidList shows the first n pids and folds the rest: one app with forty
// renderer processes must not widen the table.
func pidList(pids []int, n int) string {
	if len(pids) == 0 {
		return "—"
	}
	parts := make([]string, 0, n+1)
	for i, p := range pids {
		if i == n {
			parts = append(parts, fmt.Sprintf("+%d", len(pids)-n))
			break
		}
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ",")
}

// countsCSV renders a tally largest-first, keeping the first n and folding the
// rest into "+k more" so one busy process cannot widen the whole table.
func countsCSV(m map[string]int, n int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, 0, n+1)
	for i, k := range keys {
		if i == n {
			parts = append(parts, fmt.Sprintf("+%d more", len(keys)-n))
			break
		}
		parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
	}
	return join(parts, " · ")
}

// topCount names the most common key and how many times it occurs.
func topCount(m map[string]int) string {
	best, n := "", 0
	for k, v := range m {
		if v > n || (v == n && k < best) {
			best, n = k, v
		}
	}
	if best == "" {
		return "—"
	}
	if len(m) == 1 {
		return fmt.Sprintf("%s (%d)", best, n)
	}
	return fmt.Sprintf("%s (%d) +%d more", best, n, len(m)-1)
}

func printPressure(r *conns.Report) {
	if len(r.Pressure) == 0 {
		return
	}
	fmt.Println("\nprocesses under pressure:")
	for _, p := range r.Pressure {
		fmt.Printf("  %s(%d)  %d sockets  [%s]\n", dash(p.Process), p.PID, p.Total, join(p.Flags, ","))
		if p.Remedy != "" {
			fmt.Printf("    → %s\n", p.Remedy)
		}
	}
}

func printSocketTable(all []conns.Socket, flaggedOnly bool) {
	socks := make([]conns.Socket, 0, len(all))
	for _, s := range all {
		if flaggedOnly && len(s.Flags) == 0 {
			continue
		}
		socks = append(socks, s)
	}
	if len(socks) == 0 {
		return // an empty table under "no red flags" says nothing twice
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
}

func hostPort(ip string, port int) string {
	if ip == "" && port == 0 {
		return "—"
	}
	if port == 0 {
		return ip
	}
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

func pidStr(pid int) string {
	if pid == 0 {
		return "—"
	}
	return strconv.Itoa(pid)
}
