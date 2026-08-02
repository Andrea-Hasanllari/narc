// Package cmd wires narc's subcommands to their engines.
package cmd

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/snapshot"
	"github.com/Andrea-Hasanllari/narc/internal/tui"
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
		noSnapshot  = fs.Bool("no-snapshot", false, "don't record this sweep to disk (see `narc snapshots`)")
		snapshot    = fs.Bool("snapshot", false, "with --json: record this sweep, so a scheduled run builds history for `narc log`/`narc diff`")
		deadline    = fs.Duration("deadline", 0, "with --json: give up after this long and print what was found (exit 124)")
	)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `usage: narc subnet [flags] <CIDR|IP>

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
   when an unexpected connection arrives. narc completes a TCP handshake and
   closes it — it sends no protocol payload — but that is still a connection to
   equipment that may be running a process. The industrial set is opt-in per run
   and is never part of the default sweep or of `+"`narc doctor`"+` for this reason.
   If you are not sure the devices tolerate it, ask the controls engineer first.

flags:
`)
		fs.PrintDefaults()
	}
	// Allow flags before and/or after the positional CIDR by repeatedly
	// parsing and peeling off each leading positional.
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
	if len(positional) < 1 {
		fs.Usage()
		return fmt.Errorf("missing CIDR/IP argument")
	}
	cidr := positional[0]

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

	if *jsonOut {
		if *snapshot && *noSnapshot {
			return fmt.Errorf("--snapshot and --no-snapshot contradict each other")
		}
		if err := rejectIgnoredFlags(fs, "--json", map[string]string{
			"no-snapshot": "--json doesn't write one unless you pass --snapshot; by default it prints the sweep and touches no state",
		}); err != nil {
			return err
		}
		return runJSON(cidr, opts, *deadline, *snapshot)
	}

	if *snapshot {
		return fmt.Errorf("--snapshot is only meaningful with --json; the panel records every sweep already " +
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

// runJSON sweeps and prints the result as a JSON array (⑰).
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
func runJSON(cidr string, opts scan.Options, deadline time.Duration, record bool) error {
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
	}
	// Now hand signals back to the runtime, so a second Ctrl-C from someone who
	// has decided they want out really does kill narc.
	stop()

	scan.Finalize(hosts)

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

	if hosts == nil {
		hosts = []scan.Host{} // "[]", never "null": jq's length works on one
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(hosts); err != nil {
		return err
	}

	if code == 0 {
		return nil
	}
	fmt.Fprintf(os.Stderr, "narc: %s — output is partial (%d host%s found so far)\n",
		reason, len(hosts), plural(len(hosts)))
	return ExitError{Code: code}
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
			return nil, fmt.Errorf("invalid port %q (want a number 1-65535, or a set name: default, ot, all)", p)
		}
		add(n)
	}
	return out, nil
}
