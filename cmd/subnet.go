// Package cmd wires narc's subcommands to their engines.
package cmd

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/snapshot"
	"github.com/Andrea-Hasanllari/narc/internal/tui"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// Subnet implements `narc subnet <CIDR>`: a live L2/L3 sweep dashboard.
func Subnet(args []string) error {
	fs := flag.NewFlagSet("subnet", flag.ContinueOnError)
	var (
		portsCsv    = fs.String("ports", "", "TCP ports to probe: numbers and/or set names (default, ot, all)")
		concurrency = fs.Int("c", 50, "max concurrent hosts")
		timeout     = fs.Duration("timeout", 700*time.Millisecond, "per-probe timeout")
		noPing      = fs.Bool("no-ping", false, "skip ICMP (TCP-only liveness)")
		noResolve   = fs.Bool("no-resolve", false, "skip hostname resolution (NetBIOS/mDNS/DNS)")
		resolver    = fs.String("resolver", "", "DNS server for PTR lookups, e.g. 8.8.8.8 (bypass local/router DNS)")
		jsonOut     = fs.Bool("json", false, "print JSON to stdout instead of the TUI")
		maxHosts    = fs.Int("max-hosts", scan.DefaultMaxHosts, "refuse a prefix covering more than this many addresses")
		noSnapshot  = fs.Bool("no-snapshot", false, "don't record this sweep to disk (see narc snapshots)")
		snapshot    = fs.Bool("snapshot", false, "with --json: record this sweep, so a scheduled run builds history for narc log and narc diff")
		deadline    = fs.Duration("deadline", 0, "with --json: give up after this long and print what was found (exit 124)")
	)
	fs.Usage = func() {
		fmt.Fprint(helpOut, `usage: narc subnet [flags] <CIDR|IP>

Live L2/L3 sweep: who is on this network, what is answering, and what changed
since the last sweep of it.

PORT SETS (--ports). Numbers and set names, mixed freely:

  default   ssh, http(s), smb, rdp, mysql, postgres, mssql, http-alt, telnet
  ot        industrial: Modbus/TCP, S7comm, EtherNet/IP, OPC UA, DNP3, BACnet,
            PROFINET, FINS, MELSEC, Niagara Fox, HART-IP
  all       both

  narc subnet 10.4.0.0/24 --ports ot
  narc subnet 10.4.0.0/24 --ports default,ot,8443

⚠  BEFORE USING --ports ot ON A LIVE PLANT NETWORK. Some PLCs and field devices
   have small connection tables, and a few fault or drop their existing sessions
   when an unexpected connection arrives. On an industrial port narc completes
   a TCP handshake and closes it, with no payload, but that is still a connection
   to equipment that may be running a process. The sweep also pings every address
   and asks each host that answers for its name (NetBIOS, UDP 137, and mDNS, UDP
   5353). --no-ping --no-resolve leaves only the TCP connections. The industrial
   set is opt-in per run and is never part of the default sweep or of
   `+"`narc doctor`"+`. If you are not sure the devices tolerate it, ask the controls
   engineer first.

flags:
`)
		printFlags(fs)
	}
	// Allow flags before and/or after the positional CIDR by repeatedly
	// parsing and peeling off each leading positional.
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
		// A sweep sends packets, so narc never picks the network for you —
		// but it can name the one this host is on, as a command to copy.
		if here := doctor.Locate().Subnet; here != "" {
			return usagef("say which network to sweep — this host is on %s:\n      narc subnet %s", here, here)
		}
		fs.Usage()
		return usagef("missing CIDR/IP argument")
	}
	if len(positional) > 1 {
		return usagef("one network at a time (got %d: %s)", len(positional), strings.Join(positional, " "))
	}
	cidr := positional[0]
	if *concurrency < 1 {
		return usagef("-c %d: need at least 1 host at a time", *concurrency)
	}

	opts := scan.DefaultOptions()
	opts.Concurrency = *concurrency
	opts.Timeout = *timeout
	// --no-ping means "skip ICMP", nothing more. It used to also flip Privileged,
	// conflating two orthogonal things, while probeHost pinged unconditionally —
	// so the flag emitted ICMP anyway and merely dropped to unprivileged mode.
	opts.Ping = !*noPing
	// Raw sockets need root. Without it, fall back to pro-bing's unprivileged
	// UDP-echo path, which works only where net.ipv4.ping_group_range permits it;
	// `narc caps` reports which one you got and what it costs.
	opts.Privileged = os.Geteuid() == 0
	opts.ResolveNames = !*noResolve
	opts.Resolver = *resolver
	opts.MaxHosts = *maxHosts
	if *portsCsv != "" {
		ports, err := parsePorts(*portsCsv)
		if err != nil {
			return err
		}
		opts.Ports = ports
	}

	if _, err := scan.New(cidr, opts); err != nil {
		return UsageError{err} // before the panel or the batch run starts
	}

	// No terminal means no panel. A sweep piped into grep or redirected to a
	// file gets the same batch run --json does, printed as a table: this used to
	// fail with "could not open a new TTY", which is Bubble Tea's problem
	// leaking out as narc's answer to a perfectly reasonable command.
	if !*jsonOut && !stdoutIsTTY() {
		if *snapshot && *noSnapshot {
			return usagef("--snapshot and --no-snapshot contradict each other")
		}
		return runBatch(cidr, opts, *deadline, *snapshot, false)
	}

	if *jsonOut {
		if *snapshot && *noSnapshot {
			return usagef("--snapshot and --no-snapshot contradict each other")
		}
		if err := rejectIgnoredFlags(fs, "--json", map[string]string{
			"no-snapshot": "--json doesn't write one unless you pass --snapshot; by default it prints the sweep and touches no state",
		}); err != nil {
			return err
		}
		return runBatch(cidr, opts, *deadline, *snapshot, true)
	}

	if *snapshot {
		return usagef("--snapshot is only meaningful for a batch run (--json, or output to a pipe); the panel records every sweep already " +
			"(use --no-snapshot to suppress that)")
	}

	// --deadline is a batch concern: it exists so a pipeline can bound a sweep it
	// isn't watching. In the TUI you are watching, and `q` is the deadline.
	if err := rejectIgnoredFlags(fs, "the TUI", map[string]string{
		"deadline": "it bounds a --json sweep; in the panel, press q",
	}); err != nil {
		return err
	}

	model, err := tui.NewModel(cidr, opts)
	if err != nil {
		return err
	}
	// --no-snapshot suppresses the *write* only. The previous snapshot is still
	// read, so you keep the NEW/GONE/CHANGED diff — you just don't add to the
	// history of client hostnames and MACs sitting on this disk.
	model.SetNoSnapshot(*noSnapshot)
	p := tea.NewProgram(model, tea.WithAltScreen())
	_, err = p.Run()
	return err
}

// runBatch sweeps without a panel and prints the result — a JSON array (⑰), or
// a plain table when asJSON is false.
//
// The point of this path is piping into jq and CI, which is exactly why it used
// to fail badly: it swept under context.Background(), so Ctrl-C killed the
// process mid-sweep and the consumer got **nothing** — not a partial answer, no
// answer. A sweep is an accumulation of independent facts, so the hosts already
// found are still true; interrupting should hand them over, not discard them.
//
// So SIGINT/SIGTERM now cancel the sweep rather than the process, and --deadline
// bounds the whole run the way --timeout bounds one probe. Either way the array
// is written and the exit status says it is short: 130 for a signal and 124 for
// the deadline, following the shell and GNU timeout conventions so a script can
// tell "partial" from "clean" without parsing stderr.
func runBatch(cidr string, opts scan.Options, deadline time.Duration, record, asJSON bool) error {
	sc, err := scan.New(cidr, opts)
	if err != nil {
		return err
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx := sigCtx
	if deadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(sigCtx, deadline)
		defer cancel()
	}

	started := time.Now()
	var hosts []scan.Host
	for h := range sc.Run(ctx) {
		if h.Alive {
			hosts = append(hosts, h)
		}
	}

	// Classify *before* stop(), because signal.NotifyContext's stop function
	// cancels the context as well as unregistering the handler. Calling it first
	// makes sigCtx.Err() non-nil unconditionally, which reported every clean
	// sweep as interrupted and exited 130. Found by running it, not by reading.
	reason, code := "", 0
	switch {
	case sigCtx.Err() != nil:
		reason, code = "interrupted", 130
	case ctx.Err() != nil:
		reason, code = "deadline reached", 124
	case sc.Err() != nil:
		reason, code = sc.Err().Error(), ExitFailed
	}
	// Now hand signals back to the runtime, so a second Ctrl-C from someone who
	// has decided they want out really does kill narc.
	stop()

	hosts = scan.AddARPOnly(hosts, sc.IPs, started)
	scan.Finalize(hosts)
	scan.MarkGateway(hosts, doctor.Locate().Gateway)
	prev, _ := snapshot.LoadLatest(cidr)

	// Recording is opt-in here, and the default stays "leaves no trace": --json
	// is the piping path and a pipeline shouldn't accumulate other people's
	// hostnames and MACs on disk by surprise. But without a way to opt in there
	// is no headless way to build history at all, so a scheduled sweep could
	// never answer "what changed since last time" — the question the snapshot
	// store exists for.
	//
	// A partial sweep is never recorded. An interrupted or deadline-cut run is
	// missing hosts that are still there, and storing it would make the *next*
	// run report them as NEW — inventing a change that never happened.
	if record {
		switch {
		case code != 0:
			fmt.Fprintf(os.Stderr, "narc: not recording a partial sweep (%s) — "+
				"the next run would report the missing hosts as NEW\n", reason)
		default:
			if err := snapshot.Save(cidr, hosts); err != nil {
				fmt.Fprintf(os.Stderr, "narc: sweep printed but not recorded: %v\n", err)
			}
		}
	}

	// Read before any save below would replace it: the diff is against the
	// sweep before this one.
	if asJSON {
		if hosts == nil {
			hosts = []scan.Host{} // "[]", never "null": jq's length works on one
		}
		if err := subnetJSON.write(hosts); err != nil {
			return err
		}
	} else {
		printSweep(cidr, hosts, prev, code != 0)
	}

	if code == 0 {
		return nil
	}
	fmt.Fprintf(os.Stderr, "narc: %s — output is partial (%s found so far)\n",
		reason, words.Count(len(hosts), "host"))
	return ExitError{Code: code}
}

// printSweep is the sweep as plain text, for a pipe or a file: one host per
// line, tab-aligned, no colour, with what changed since the previous recorded
// sweep in the last column. A partial sweep doesn't know who is gone.
func printSweep(cidr string, hosts []scan.Host, prev *snapshot.Snapshot, partial bool) {
	sort.Slice(hosts, func(i, j int) bool { return ipBefore(hosts[i].IP, hosts[j].IP) })
	diff := snapshot.Diff(prev, hosts)

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "IP\tHOSTNAME\tMAC\tVENDOR\tRTT\tPORTS\tFLAGS")
	for _, h := range hosts {
		rtt := "—"
		if h.ICMP {
			rtt = rttLabel(h.RTT)
		}
		ports := make([]string, len(h.OpenPorts))
		for i, p := range h.OpenPorts {
			ports[i] = strconv.Itoa(p)
		}
		var flags []string
		if h.Role != "" {
			flags = append(flags, h.Role)
		}
		flags = append(flags, h.Flags...)
		switch diff[h.IP] {
		case snapshot.New:
			flags = append(flags, "NEW")
		case snapshot.Changed:
			flags = append(flags, "CHANGED")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			h.IP, dash(h.Hostname), dash(h.MAC), dash(h.Vendor), rtt, dash(strings.Join(ports, ",")), strings.Join(flags, ","))
	}
	// A host that was there last time and is not now has no row of its own to
	// carry the flag, so it gets one.
	var gone []string
	for ip, ch := range diff {
		if ch == snapshot.Gone && !partial {
			gone = append(gone, ip)
		}
	}
	sort.Slice(gone, func(i, j int) bool { return ipBefore(gone[i], gone[j]) })
	for _, ip := range gone {
		fmt.Fprintf(tw, "%s\t-\t-\t-\t-\t-\tGONE\n", ip)
	}
	tw.Flush()

	summary := fmt.Sprintf("%s on %s", words.Count(len(hosts), "host"), cidr)
	if prev == nil {
		summary += " · no earlier sweep recorded to compare with"
	}
	fmt.Fprintln(os.Stderr, summary)
}

// ipBefore orders addresses numerically, so .9 sorts before .10.
func ipBefore(a, b string) bool {
	pa, errA := netip.ParseAddr(a)
	pb, errB := netip.ParseAddr(b)
	if errA != nil || errB != nil {
		return a < b
	}
	return pa.Less(pb)
}

// parsePorts accepts numbers and named sets, mixed freely:
//
//	--ports 502,44818        just those two
//	--ports ot               the industrial set
//	--ports default,ot       both
//
// Named sets are here because "the industrial ports" is a thing an operator
// wants to ask for, and making them type ten numbers guarantees they eventually
// mistype one and conclude the device is down.
func parsePorts(csv string) ([]int, error) {
	seen := map[int]bool{}
	var out []int
	add := func(ports ...int) {
		for _, n := range ports {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	for _, p := range strings.Split(csv, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if set, ok := scan.PortSet(strings.ToLower(p)); ok {
			add(set...)
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, usagef("invalid port %q (want a number 1-65535, or a set name: default, ot, all)", p)
		}
		add(n)
	}
	return out, nil
}

// rttLabel is the RTT cell: never "0s" for a reply faster than the unit shown.
func rttLabel(d time.Duration) string {
	return tui.RTT(d, 10*time.Microsecond)
}
