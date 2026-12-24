package cmd

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/baseline"
	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/nic"
	"github.com/Andrea-Hasanllari/narc/internal/remote"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// Baseline implements `narc baseline <save|list|rm|show>`.
func Baseline(args []string) error {
	if len(args) == 0 {
		baselineUsage()
		return usagef("need a subcommand: save, list, show or rm")
	}
	if isHelpArg(args[0]) {
		HelpRequested()
		baselineUsage()
		return flag.ErrHelp
	}
	switch args[0] {
	case "save":
		return baselineSave(args[1:])
	case "list", "ls":
		return baselineList(args[1:])
	case "rm", "remove":
		return baselineRemove(args[1:])
	case "show":
		return baselineShow(args[1:])
	case "path":
		fmt.Println(baseline.Dir())
		return nil
	default:
		baselineUsage()
		return usagef("unknown subcommand %q", args[0])
	}
}

func baselineUsage() {
	fmt.Fprint(helpOut, `usage: narc baseline <save|list|show|rm|path>

Records what this machine's network posture looks like while it is known good,
so `+"`narc drift`"+` can later say what changed.

An industrial network is the ideal case for this because it is static: the same
devices, the same open ports, every day for years. On a network like that,
anything new is either the fault or the cause of it — and nobody remembers what
the port list looked like eight months ago.

Take the baseline the day the line is signed off and working. That is the
whole trick; a baseline captured during an outage records the outage.

  narc baseline save                      capture this host's posture
  narc baseline save --sweep 10.4.0.0/24  also inventory the segment
  narc baseline save pre-upgrade          keep more than one (or --name)
  narc baseline save --note "line 3 ok"   say why this state is the good one
  narc baseline save --force              replace the one of the same name
  narc baseline save --host pi@line3 l3   collect another machine's over SSH
  narc baseline list                      what's stored
  narc baseline show [name]               print one as JSON
  narc baseline rm <name>                 delete one
  narc baseline path                      the directory they are stored in

Sweeping is opt-in and needs a CIDR: it sends packets, and on a production or
OT segment that is not narc's decision to make unasked.

`)
}

func baselineSave(args []string) error {
	fs := flag.NewFlagSet("baseline save", flag.ContinueOnError)
	var (
		name  = fs.String("name", baseline.DefaultName, "baseline name")
		note  = fs.String("note", "", "free-text note — why this state is the reference")
		sweep = fs.String("sweep", "", "also inventory this CIDR (sends packets)")
		force = fs.Bool("force", false, "replace an existing baseline of the same name")
		host  = fs.String("host", "", "collect from a remote host over SSH (user@host, or an ~/.ssh/config alias)")
		sshTO = fs.Duration("ssh-timeout", 30*time.Second, "budget for the remote collection")
	)
	fs.Usage = func() { baselineUsage(); subFlags(fs) }
	positional, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if *name, err = nameArg(positional, fs, "name"); err != nil {
		return err
	}
	if err := validNames(*name); err != nil {
		return err
	}
	// Refuse before connecting, not after: a sweep run here would inventory
	// *this* machine's network and then be silently attached to the remote
	// host's baseline, which is a wrong answer rather than a missing one.
	if *host != "" && *sweep != "" {
		return usagef("--sweep cannot be combined with --host: the sweep would run from this "+
			"machine, not from %s. Run `narc baseline save --sweep %s` on that host instead",
			*host, *sweep)
	}

	if *host != "" {
		if err := remote.Target(*host).Check(); err != nil {
			return UsageError{err}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var (
		links     []nic.Link
		listeners []conns.Socket
		hostname  string
		limits    []string
		unread    []string
		where     = doctor.Locate()
	)
	if *host != "" {
		// A remote posture is collected in one SSH round trip and parsed by the
		// same code the local path uses; see internal/remote.
		o := remote.DefaultOptions()
		o.Timeout = *sshTO
		coll, err := remote.Collect(ctx, remote.Target(*host), o)
		if err != nil {
			return err
		}
		p, err := coll.BuildPosture()
		if err != nil {
			return err
		}
		links, listeners, hostname, limits, unread = p.Links, p.Listeners, p.Hostname, p.Limits, p.Unread
		// Its place on the network, not this machine's: that was stored once,
		// and two hosts behind different gateways compared as equal (F129).
		where = p.Location
		if hostname == "" {
			hostname = remote.Target(*host).Host()
		}
	} else {
		var (
			noLinks string
			err     error
		)
		links, listeners, noLinks, err = capturePosture(ctx)
		if err != nil {
			return err
		}
		if noLinks != "" {
			limits, unread = append(limits, noLinks), append(unread, baseline.PartLinks)
		}
		hostname, _ = os.Hostname()
	}

	var hosts []scan.Host
	if *sweep != "" {
		var err error
		hosts, err = sweepHosts(ctx, *sweep)
		if err != nil {
			return fmt.Errorf("sweeping %s: %w", *sweep, err)
		}
	}

	b := baseline.Capture(*name, *note, hostname, Version, links, listeners, *sweep, hosts)
	b.Limits, b.Unread, b.Location = limits, unread, where
	if *host != "" {
		b.Source = string(*host)
	}

	p, err := baseline.Save(b, *force)
	if err != nil {
		return err
	}

	fmt.Printf("%s baseline %s%s\n", dGreen.Render("✓"), dCyan.Render(*name),
		remoteSuffix(*host))
	fmt.Printf("  %s\n", dDim.Render(fmt.Sprintf(
		"%s, %s%s", words.Count(len(b.Links), "interface"), words.Count(len(b.Listeners), "listener"), sweptSuffix(b))))
	fmt.Printf("  %s\n", dDim.Render(p))
	if *sweep == "" && *host == "" {
		fmt.Printf("  %s\n", dDim.Render(
			"no subnet inventory — pass --sweep <CIDR> to detect devices appearing or vanishing"))
	} else if *sweep == "" && *host != "" {
		// Don't suggest a flag this command has just refused: a sweep from here
		// would inventory the wrong network.
		fmt.Printf("  %s\n", dDim.Render(
			"no subnet inventory — run `narc baseline save --sweep <CIDR>` on "+*host+" itself for that"))
	}
	for _, l := range b.Limits {
		fmt.Printf("  %s\n", dDim.Render("not captured: "+l))
	}
	if *host != "" {
		fmt.Printf("  %s\n", dRemedy.Render("→ diff it against another machine with: narc compare <a> <b>"))
	} else {
		later := "narc drift"
		if *name != baseline.DefaultName {
			later += " " + *name
		}
		fmt.Printf("  %s\n", dRemedy.Render("→ compare against it later with: "+later))
	}
	return nil
}

func remoteSuffix(host string) string {
	if host == "" {
		return ""
	}
	return dDim.Render("  (from " + host + ")")
}

func sweptSuffix(b *baseline.Baseline) string {
	if b.Sweep == nil {
		return ""
	}
	return fmt.Sprintf(", %s on %s", words.Count(len(b.Sweep.Hosts), "host"), b.Sweep.CIDR)
}

// capturePosture reads the two local collectors a baseline is built from.
// Failure here is fatal rather than partial: a baseline missing half the
// machine would later report every absent thing as drift.
//
// Interfaces are the exception, where this system has none to read: noLinks
// then says why, and a comparison leaves them out.
func capturePosture(ctx context.Context) (links []nic.Link, listeners []conns.Socket, noLinks string, err error) {
	if ok, why := nic.Support(); !ok {
		noLinks = "interfaces could not be read: " + why
	} else {
		s, err := nic.Collect(nic.DefaultOptions())
		if err != nil {
			return nil, nil, "", fmt.Errorf("reading interfaces: %w", err)
		}
		links = s.Links
	}

	o := conns.DefaultOptions()
	o.IncludeListen = true // the exposure surface is the point
	o.IncludeUDP = true
	c, err := conns.Local(o)
	if err != nil {
		return nil, nil, "", fmt.Errorf("reading sockets: %w", err)
	}
	defer c.Close()
	rep, err := c.Collect(ctx)
	if err != nil {
		return nil, nil, "", fmt.Errorf("reading sockets: %w", err)
	}
	return links, rep.Sockets, noLinks, nil
}

func sweepHosts(ctx context.Context, cidr string) ([]scan.Host, error) {
	o := scan.DefaultOptions()
	o.Privileged = os.Geteuid() == 0
	sc, err := scan.New(cidr, o)
	if err != nil {
		return nil, UsageError{err}
	}
	var hosts []scan.Host
	for h := range sc.Run(ctx) {
		hosts = append(hosts, h)
	}
	if err := ctx.Err(); err != nil {
		// The hosts it did not reach would be stored, or compared, as absent.
		return nil, fmt.Errorf("interrupted before it was complete (%w)", err)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	// Finalize fills MACs from the ARP table the sweep itself populated and
	// flags multi-ip hosts; it mutates in place rather than returning.
	scan.Finalize(hosts)
	return answered(hosts), nil
}

// answered keeps the hosts that are there. A sweep also reports each address
// that stayed silent, and those were stored and counted: "14 hosts" on an empty
// /28 (F139). No host at all is an empty list, not nil: the sweep did run.
func answered(hosts []scan.Host) []scan.Host {
	there := []scan.Host{}
	for _, h := range hosts {
		if h.Alive {
			there = append(there, h)
		}
	}
	return there
}

func baselineList(args []string) error {
	fs := flag.NewFlagSet("baseline list", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "machine-readable")
	fs.Usage = func() { baselineUsage(); subFlags(fs) }
	if err := parseNoArgs(fs, args, "to see one baseline: narc baseline show <name>"); err != nil {
		return err
	}
	entries, err := baseline.List()
	if err != nil {
		return err
	}
	if *jsonOut {
		return baselineListJSON.write(entries)
	}
	if len(entries) == 0 {
		fmt.Println("no baselines stored")
		fmt.Printf("%s\n", dRemedy.Render("→ take one while the machine is known good: narc baseline save"))
		return nil
	}
	fmt.Printf("%s\n", dDim.Render(fmt.Sprintf("%-16s %-20s %-10s %-9s %s",
		"NAME", "CAPTURED", "LINKS", "LISTENERS", "SWEEP")))
	for _, e := range entries {
		fmt.Printf("%s %s %s %s %s\n",
			padRight(e.Name, 16),
			padRight(e.Captured.Format("2006-01-02 15:04"), 20),
			padRight(fmt.Sprint(e.Links), 10),
			padRight(fmt.Sprint(e.Ports), 9),
			nzDash(e.Sweep))
		if e.Note != "" {
			fmt.Printf("  %s\n", dDim.Render(e.Note))
		}
	}
	fmt.Printf("\n%s\n", dDim.Render("stored in "+baseline.Dir()))
	return nil
}

func baselineShow(args []string) error {
	fs := flag.NewFlagSet("baseline show", flag.ContinueOnError)
	fs.Usage = func() { baselineUsage(); subFlags(fs) }
	names, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(names) > 1 {
		return usagef("one name at a time — got %s", strings.Join(names, ", "))
	}
	name := baseline.DefaultName
	if len(names) == 1 {
		name = names[0]
	}
	if err := validNames(name); err != nil {
		return err
	}
	b, err := baseline.Load(name)
	if err != nil {
		return err
	}
	return baselineJSON.write(b)
}

func baselineRemove(args []string) error {
	fs := flag.NewFlagSet("baseline rm", flag.ContinueOnError)
	fs.Usage = func() { baselineUsage(); subFlags(fs) }
	names, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(names) != 1 {
		return usagef("need one baseline name: narc baseline rm <name>")
	}
	if err := validNames(names[0]); err != nil {
		return err
	}
	if err := baseline.Remove(names[0]); err != nil {
		return err
	}
	fmt.Printf("%s removed baseline %s\n", dGreen.Render("✓"), names[0])
	return nil
}

// Drift implements `narc drift`: what changed since the machine was known good.
func Drift(args []string) error {
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	var (
		name    = fs.String("baseline", baseline.DefaultName, "which baseline to compare against")
		sweep   = fs.String("sweep", "", "re-inventory this CIDR to compare hosts (defaults to the baseline's own CIDR)")
		noSweep = fs.Bool("no-sweep", false, "skip the sweep even if the baseline has one")
		jsonOut = fs.Bool("json", false, "machine-readable")
	)
	fs.Usage = func() {
		fmt.Fprint(helpOut, `usage: narc drift [name]

Compares this machine against a baseline taken while it was known good, and
reports what appeared, what vanished, and what changed identity.

What it will NOT report is reachability: a host that missed a ping is not drift,
it is a host that missed a ping. Drift means identity or exposure — the same
rule `+"`narc diff`"+` uses, and the same code.

A new listening port is the highest-value line this command prints: it is how
new software, a re-imaged device or an unapproved service announces itself on a
network that is supposed to be static.

Interface error counters are compared as growth since the baseline, which
answers a question `+"`narc nic`"+` structurally cannot: it only ever compares two
samples seconds apart, so a cable that has been degrading for months is
invisible to it and obvious here.

exit status: 0 no drift · 1 drift found · 69 no baseline, or a part could not be read

examples:
  narc drift
  narc drift --baseline pre-upgrade
  narc drift --json | jq '.changes[] | select(.area=="listener")'

flags:
`)
		printFlags(fs)
	}
	positional, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if *name, err = nameArg(positional, fs, "baseline"); err != nil {
		return err
	}

	if err := validNames(*name); err != nil {
		return err
	}
	b, err := baseline.Load(*name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "narc drift: %v\n", err)
		return ExitError{Code: ExitFailed}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	links, listeners, noLinks, err := capturePosture(ctx)
	if err != nil {
		return err
	}

	var hosts []scan.Host
	cidr := *sweep
	if cidr == "" && b.Sweep != nil {
		cidr = b.Sweep.CIDR
	}
	if cidr != "" && !*noSweep {
		hosts, err = sweepHosts(ctx, cidr)
		if err != nil {
			return fmt.Errorf("sweeping %s: %w", cidr, err)
		}
	}

	now := baseline.Capture(b.Name, "", b.Host, "", links, listeners, cidr, hosts)
	if noLinks != "" {
		now.Limits, now.Unread = []string{noLinks}, []string{baseline.PartLinks}
	}
	rep := b.CompareCaptured(now)

	if *jsonOut {
		if err := driftJSON.write(rep); err != nil {
			return err
		}
	} else {
		printDrift(rep, b, partly(b, now))
	}
	return compareExit(rep, b, now)
}

// compareExit is 1 for a difference and 0 for none. "None" needs both sides to
// have been read: with a part missing it is 69, narc could not do the job.
func compareExit(r *baseline.Report, a, b *baseline.Baseline) error {
	switch {
	case len(r.Changes) > 0:
		return ExitError{Code: 1}
	case partly(a, b):
		return ExitError{Code: ExitFailed}
	}
	return nil
}

// partly is true when a part of either side could not be read.
func partly(a, b *baseline.Baseline) bool { return len(a.Unread)+len(b.Unread) > 0 }

// printUnchecked keeps a short list from reading as "nothing differs" when narc
// looked at only part of the picture.
func printUnchecked(r *baseline.Report) {
	if len(r.Unchecked) == 0 {
		return
	}
	fmt.Println()
	for _, u := range r.Unchecked {
		fmt.Printf("%s %s\n", dDim.Render("·"), dDim.Render("not compared: "+u))
	}
}

func printDrift(r *baseline.Report, b *baseline.Baseline, partly bool) {
	fmt.Printf("%s %s %s   %s\n",
		dTitle.Render("narc"), dDim.Render("· drift ·"), dCyan.Render(r.Baseline),
		dDim.Render("taken "+r.Age))
	if b.Note != "" {
		fmt.Printf("  %s\n", dDim.Render(b.Note))
	}

	if len(r.Changes) == 0 && partly {
		fmt.Printf("\n%s %s\n", dYellow.Render("?"),
			"no change in what narc could compare, and a part could not be read")
	} else if len(r.Changes) == 0 {
		fmt.Printf("\n%s %s\n", dGreen.Render("✓"),
			"nothing has changed since the baseline")
	} else {
		fmt.Println()
		for i, c := range r.Changes {
			mark := dYellow.Render("~")
			switch c.Kind {
			case "appeared":
				mark = dRed.Render("+")
			case "vanished":
				mark = dRed.Render("-")
			case "grown":
				mark = dYellow.Render("↑")
			}
			fmt.Printf("%2d  %s %s %s\n", i+1, mark,
				padRight(dDim.Render(c.Area), 9), c.Subject)
			fmt.Printf("      %s\n", c.Detail)
			if c.Why != "" {
				fmt.Printf("      %s\n", dDim.Render(c.Why))
			}
		}
	}

	printUnchecked(r)
}

func nzDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// Compare implements `narc compare <a> <b>`: two machines, side by side.
//
// The single most effective move in real debugging is "one works, one doesn't —
// diff them", and narc could not do it. It compares two stored baselines rather
// than two live hosts, because narc has no way to collect a remote posture yet
// (that is the agentless-SSH item). In practice you run `narc baseline save` on
// each machine and copy one file across — or lift it out of a `narc bundle`,
// which carries the same data.
func Compare(args []string) error {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "machine-readable")
	fs.Usage = func() {
		fmt.Fprint(helpOut, `usage: narc compare <baseline-a> <baseline-b>

Diffs two machines' recorded postures — the working one against the broken one.

This is a peer comparison, not a drift comparison, and it suppresses what two
machines are supposed to disagree about: MAC addresses and error counters. Two
boxes legitimately have different MACs and different lifetime error totals, and
reporting those would bury the differences that matter — a service running on
one and not the other, a link negotiated differently, an interface missing.

narc compares stored baselines, not live hosts. Record both machines while you
can: `+"`narc baseline save --host user@host <name>`"+` collects another machine's
posture over SSH with nothing installed on it. Or run `+"`narc baseline save`"+` there
and copy the file into the directory `+"`narc baseline path`"+` prints, or lift it from
a bundle.

exit status: 0 identical · 1 differences found · 69 a baseline is missing,
             or a part of one could not be read

examples:
  narc compare line3-hmi-good line3-hmi-broken
  narc compare pre-upgrade post-upgrade --json

flags:
`)
		printFlags(fs)
	}
	// Flags either side of the names: `narc compare a b --json`, the form
	// this command's own help shows, used to drop --json and print the table.
	names, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(names) != 2 {
		fs.Usage()
		return usagef("need two baseline names (got %d)", len(names))
	}

	if err := validNames(names...); err != nil {
		return err
	}
	a, err := baseline.Load(names[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "narc compare: %v\n", err)
		return ExitError{Code: ExitFailed}
	}
	b, err := baseline.Load(names[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "narc compare: %v\n", err)
		return ExitError{Code: ExitFailed}
	}

	rep := a.ComparePeer(b)

	if *jsonOut {
		if err := compareJSON.write(rep); err != nil {
			return err
		}
	} else {
		printCompare(rep, a, b)
	}
	return compareExit(rep, a, b)
}

func printCompare(r *baseline.Report, a, b *baseline.Baseline) {
	fmt.Printf("%s %s %s %s %s\n",
		dTitle.Render("narc"), dDim.Render("· compare ·"),
		dCyan.Render(a.Name), dDim.Render("vs"), dCyan.Render(b.Name))
	fmt.Printf("  %s\n", dDim.Render(fmt.Sprintf("%s (%s)  ·  %s (%s)",
		nz(a.Host), a.Captured.Format("2006-01-02 15:04"),
		nz(b.Host), b.Captured.Format("2006-01-02 15:04"))))

	if len(r.Changes) == 0 {
		mark := dGreen.Render("✓")
		if partly(a, b) {
			mark = dYellow.Render("?")
		}
		fmt.Printf("\n%s %s\n", mark, "no difference in anything narc compared")
		fmt.Printf("  %s\n", dDim.Render(
			"MACs and error counters are excluded — two machines are supposed to differ there"))
		printUnchecked(r)
		return
	}

	fmt.Println()
	for i, c := range r.Changes {
		mark := dYellow.Render("~")
		switch c.Kind {
		case "appeared":
			mark = dRed.Render("+")
		case "vanished":
			mark = dRed.Render("-")
		}
		// In a peer comparison "appeared"/"vanished" mean "only on B" and "only
		// on A"; the arrow direction is what the reader needs, not the words.
		fmt.Printf("%2d  %s %s %s\n", i+1, mark, padRight(dDim.Render(c.Area), 9), c.Subject)
		fmt.Printf("      %s\n", peerPhrasing(c, a, b))
		if c.Why != "" {
			fmt.Printf("      %s\n", dDim.Render(c.Why))
		}
	}

	printUnchecked(r)
}

// peerPhrasing rewrites drift wording ("not listening at baseline") into the
// side-by-side wording a peer comparison needs ("only on line3-hmi-broken").
// The underlying comparison is the same; only the sentence changes.
func peerPhrasing(c baseline.Change, a, b *baseline.Baseline) string {
	switch c.Kind {
	case "appeared":
		return "only on " + b.Name
	case "vanished":
		return "only on " + a.Name
	default:
		return c.Detail
	}
}

// validNames refuses a name that no baseline can have, as the typing mistake it
// is: "none stored under that name" would be another answer.
func validNames(names ...string) error {
	for _, n := range names {
		if err := baseline.ValidName(n); err != nil {
			return UsageError{err}
		}
	}
	return nil
}
