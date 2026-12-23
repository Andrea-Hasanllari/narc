package cmd

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/Andrea-Hasanllari/narc/internal/why"
)

var (
	wLayer   = lipgloss.NewStyle().Bold(true).Foreground(adapt("238", "250"))
	wVerdict = lipgloss.NewStyle().Bold(true)
)

// Why implements `narc why <target>`: walk every layer between here and one
// destination, and name the one that broke.
func Why(args []string) error {
	fs := flag.NewFlagSet("why", flag.ContinueOnError)
	var (
		jsonOut = fs.Bool("json", false, "print JSON instead of the walk")
		timeout = fs.Duration("timeout", 10*time.Second, "whole-walk budget")
		noSelf  = fs.Bool("no-self", false, "skip the local socket correlation")
		noPath  = fs.Bool("no-path", false, "skip the path-MTU probe and the hop walk")
		deep    = fs.Bool("deep", false, "also run nmap -sV for a product/version string (adds seconds; needs nmap)")
		dsnFile = fs.String("dsn-file", "", "read the database connection string from this file (\"-\" for stdin)")
		every   = fs.Duration("every", 0, "walk again on this interval, printing only when the answer changes (Ctrl-C stops)")
		until   = fs.Bool("until-change", false, "with --every: exit at the first change, with the new walk's status")
		hook    = fs.String("exec", "", "with --every: run this through /bin/sh on each change (the report is on stdin, NARC_WHY_* in the environment)")
	)
	fs.Usage = func() {
		fmt.Fprintf(helpOut, `usage: narc why <host[:port]>

Walks one destination layer by layer — name, route, port, TLS, application,
dependency — and ends in a single sentence naming the layer that broke. Also
reports what this host is doing to that peer, which is the failure the layers
above cannot express.

Read-only: narc diagnoses, you remediate.

The port is optional. Without one, narc answers "can I reach this host at all"
and lists what is listening; when 443 is open it walks TLS and the application
on 443 (else on 80, when that is open), and says so. Name a port to walk a
different service.

Set $NARC_DSN (or --dsn-file) to fold the target database's own health into the
verdict. narc refuses to use it if it points somewhere other than the target.

exit status: 0 healthy · 1 degraded · 2 broken · 69 narc could not tell

To catch a fault that comes and goes, --every re-walks on an interval and
prints only when the answer changes — the exit status, the culprit or a
layer's status, not a measurement. --until-change stops at the first change;
--exec runs a command on each one with NARC_WHY_TARGET, _ANSWER, _PREVIOUS,
_CULPRIT, _VERDICT, _EXIT and _PREVIOUS_EXIT set and the report as JSON on
stdin. Interrupted, it exits with the last answer's status.

examples:
  narc why db-prod.corp.lan:5432
  narc why 10.0.0.5
  narc why https://api.internal
  narc why db-prod:5432 --json | jq '.culprit'
  narc why https://api.internal --every 30s --exec 'notify-send "$NARC_WHY_ANSWER"'

flags:
`)
		printFlags(fs)
	}

	// Flags may appear before or after the target.
	positional, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(positional) < 1 {
		fs.Usage()
		return usagef("need a target, e.g. `narc why db-prod:5432`")
	}
	if len(positional) > 1 {
		return usagef("one target at a time (got %d: %s)", len(positional), strings.Join(positional, " "))
	}

	target, err := why.ParseTarget(positional[0])
	if err != nil {
		return UsageError{err}
	}

	opts := why.DefaultOptions()
	opts.Timeout = *timeout
	opts.NoSelf = *noSelf
	opts.NoPath = *noPath
	opts.Deep = *deep
	opts.DSN, err = whyDSN(*dsnFile)
	if err != nil {
		return err
	}

	w := watchSpec{every: *every, untilChange: *until, exec: *hook, json: *jsonOut}
	if err := w.validate(); err != nil {
		return err
	}
	if w.every > 0 {
		return whyWatch(target, opts, w)
	}

	var live *whyLive
	if !*jsonOut && stdoutIsTTY() {
		live = newWhyLive(target.String())
		opts.Progress = live.update
	}
	rep := why.Run(context.Background(), target, opts)
	if live != nil {
		live.stop()
	}

	if *jsonOut {
		if err := whyJSON.write(rep); err != nil {
			return err
		}
	} else {
		printWhy(rep)
	}

	if code := rep.ExitCode(); code != 0 {
		return ExitError{Code: code}
	}
	return nil
}

// whyDSN reuses the credential-handling rules from `narc db` — a file or stdin
// first, then the environment — so a connection string still never has to reach
// argv. `why` has no positional DSN at all, which is why this is a thin wrapper.
func whyDSN(dsnFile string) (string, error) {
	if dsnFile == "" {
		return os.Getenv("NARC_DSN"), nil
	}
	return resolveDSN(nil, dsnFile)
}

func printWhy(r *why.Report) {
	fmt.Printf("%s %s %s   %s\n",
		dTitle.Render("narc"), dDim.Render("· why ·"), dCyan.Render(r.Target),
		dDim.Render(elapsedLabel(r.Elapsed)))
	if r.IP != "" && r.IP != r.Host {
		fmt.Printf("%s\n", dDim.Render("  "+r.Host+" → "+r.IP))
	}
	if r.WalkedPort != 0 {
		fmt.Printf("%s\n", dDim.Render(fmt.Sprintf("  no port named — TLS and APP speak for :%d", r.WalkedPort)))
	}
	fmt.Println()

	for _, l := range r.Layers {
		mark, subject := whyMark(l.Status), l.Subject
		if subject == "" {
			subject = "—"
		}
		// Layer, what was probed, the mark, then the measurement. The mark sits
		// in the middle so the ✓/✗ column scans vertically.
		printWrapped(fmt.Sprintf("%s %s  %s ", wLayer.Render(pad3(l.Name)), dDim.Render(padRight(subject, 34)), mark),
			42, whyDetail(l), lipgloss.NewStyle())

		if l.Finding != nil {
			printWrapped("        "+dRemedy.Render("→")+" ", 10, l.Finding.Remedy, dRemedy)
		}
		for _, f := range l.Extra {
			fmt.Printf("        %s %s\n", dDim.Render("·"), dDim.Render(f.Title))
		}
	}

	fmt.Println()
	lead, style := dGreen.Render("✓"), dGreen
	switch {
	case r.Culprit != "":
		lead, style = dRed.Render("✗"), dRed
	case r.ExitCode() == 1:
		lead, style = dYellow.Render("⚠"), dYellow
	case r.ExitCode() != 0:
		lead, style = dYellow.Render("?"), dYellow
	}
	printWrapped(lead+" "+dDim.Render("verdict:")+" ", 11, r.Verdict, style.Inherit(wVerdict))
}

// whyDetail is the right-hand column: the finding's title when something is
// wrong, the measurement when it isn't.
func whyDetail(l why.Layer) string {
	if l.Finding != nil {
		switch l.Status {
		case why.Broken:
			return dRed.Render(l.Finding.Title)
		case why.Degraded:
			return dYellow.Render(l.Finding.Title)
		}
	}
	switch l.Status {
	case why.Skipped:
		return dYellow.Render(orDash(l.Detail, "narc couldn't check this"))
	case why.Unreached:
		return dDim.Render(orDash(l.Detail, "not reached — an earlier layer broke"))
	case why.NA:
		return dDim.Render(orDash(l.Detail, "does not apply"))
	default:
		return dDim.Render(l.Detail)
	}
}

func orDash(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// whyMark is the status column. Skipped and Unreached deliberately do not get a
// ✓: narc not looking must never read the same as narc finding nothing wrong.
func whyMark(s why.Status) string {
	switch s {
	case why.Broken:
		return dRed.Render("✗")
	case why.Degraded:
		return dYellow.Render("⚠")
	case why.Skipped:
		return dYellow.Render("?")
	case why.Unreached, why.NA:
		return dDim.Render("·")
	default:
		return dGreen.Render("✓")
	}
}

func pad3(s string) string { return padRight(s, 4) }

// padRight fits s to w terminal cells. Measured with ansi.StringWidth rather
// than len() or a rune count for the same reason as ⑨: a cert subject or an
// internal hostname can carry two-cell characters, and counting runes would
// misalign every column to its right.
func padRight(s string, w int) string {
	if ansi.StringWidth(s) > w {
		s = ansi.Truncate(s, w, "…")
	}
	if n := w - ansi.StringWidth(s); n > 0 {
		s += strings.Repeat(" ", n)
	}
	return s
}
