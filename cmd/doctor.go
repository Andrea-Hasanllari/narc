package cmd

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// ExitError carries a specific shell exit status up to main. `narc doctor` uses
// it so scripts and cron can branch on severity: 0 clean, 1 warnings, 2 critical.
type ExitError struct{ Code int }

// Version is narc's build stamp, copied here from main at startup. It lives in
// main so build.sh's `-X main.version` keeps working; commands that need to
// record which narc produced an artefact (bundle) read it from here.
var Version = "dev"

func (e ExitError) Error() string { return fmt.Sprintf("exit status %d", e.Code) }

// The CLI palette, as light/dark pairs — the console's (internal/tui/view.go),
// so the two agree. It used to be fixed dark-terminal colours: on a light
// background the remedy line (80) and warnings (214) were pale cyan and pale
// orange on white, and `why`'s layer names (250) nearly invisible (F64). The
// dark values are unchanged.
func adapt(light, dark string) lipgloss.AdaptiveColor {
	return lipgloss.AdaptiveColor{Light: light, Dark: dark}
}

var (
	dTitle    = lipgloss.NewStyle().Bold(true).Foreground(adapt("56", "63"))
	dDim      = lipgloss.NewStyle().Foreground(adapt("243", "240"))
	dGreen    = lipgloss.NewStyle().Foreground(adapt("28", "42"))
	dYellow   = lipgloss.NewStyle().Foreground(adapt("130", "214"))
	dRed      = lipgloss.NewStyle().Bold(true).Foreground(adapt("160", "203"))
	dCyan     = lipgloss.NewStyle().Foreground(adapt("30", "80"))
	dRemedy   = lipgloss.NewStyle().Foreground(adapt("30", "80"))
	dCritical = lipgloss.NewStyle().Bold(true).Foreground(adapt("160", "203"))
	dWarning  = lipgloss.NewStyle().Bold(true).Foreground(adapt("130", "214"))
	dInfo     = lipgloss.NewStyle().Foreground(adapt("241", "245"))
)

// Doctor implements `narc doctor`: one command, no arguments, that says what's
// wrong on this host and its network — and what to do about each thing.
func Doctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	var (
		jsonOut = fs.Bool("json", false, "print JSON instead of the report")
		timeout = fs.Duration("timeout", 15*time.Second, "whole-run budget")
		quiet   = fs.Bool("quiet", false, "print only findings — no passed-check summary")
	)
	fs.Usage = func() {
		fmt.Fprintf(helpOut, "usage: narc doctor [flags]\n\n"+
			"Triage this host and its network, ranked worst-first, with a fix for\n"+
			"each finding. Read-only: narc never changes anything.\n\n"+
			"Set $NARC_DSN to fold database health into the same verdict.\n\n"+
			"exit status: 0 clean · 1 warnings · 2 critical\n\nflags:\n")
		printFlags(fs)
	}
	if err := parseNoArgs(fs, args, "it looks at this host. For another one: narc why <host>"); err != nil {
		return err
	}

	opts := doctor.DefaultOptions()
	opts.Timeout = *timeout
	opts.DSN = os.Getenv("NARC_DSN")

	rep := doctor.Run(context.Background(), opts)

	if *jsonOut {
		if err := doctorJSON.write(rep); err != nil {
			return err
		}
	} else {
		printDoctor(rep, *quiet)
	}

	if code := rep.ExitCode(); code != 0 {
		return ExitError{Code: code}
	}
	return nil
}

func printDoctor(r *doctor.Report, quiet bool) {
	// Header: where narc looked, and how long it took.
	loc := []string{}
	if r.Host != "" {
		loc = append(loc, dCyan.Render(r.Host))
	}
	if r.Subnet != "" {
		loc = append(loc, dCyan.Render(r.Subnet))
	}
	if r.Iface != "" {
		loc = append(loc, dDim.Render("via "+r.Iface))
	}
	fmt.Printf("%s %s %s   %s\n",
		dTitle.Render("narc"), dDim.Render("· doctor ·"), strings.Join(loc, dDim.Render(" · ")),
		dDim.Render(elapsedLabel(r.Elapsed)))

	crit, warn, info := countBySeverity(r)
	fmt.Println()
	switch {
	case len(r.Findings) == 0:
		fmt.Println(dGreen.Render("✓ nothing wrong found"))
	default:
		fmt.Println(summaryLine(crit, warn, info))
	}

	// Findings, worst first. Each one is two lines: what, then what to do —
	// the second line is the reason this command exists.
	if len(r.Findings) > 0 {
		fmt.Println()
	}
	for i, f := range r.Findings {
		fmt.Printf("%s  %s  %s\n",
			dDim.Render(fmt.Sprintf("%2d", i+1)), severityBadge(f.Severity), f.Title)
		if f.Detail != "" {
			printWrapped("      ", 6, f.Detail, dDim)
		}
		printWrapped("      "+dRemedy.Render("→")+" ", 8, f.Remedy, dRemedy)
	}

	if quiet {
		return
	}

	// What narc checked and found fine. A clean bill of health is information,
	// and on an incident call it's the information that rules things out.
	if len(r.OK) > 0 {
		fmt.Println()
		for i, line := range wrapJoin(r.OK, " · ", 96) {
			lead := " " // continuation lines align under the first item
			if i == 0 {
				lead = dGreen.Render("✓")
			}
			fmt.Printf("%s %s\n", lead, dDim.Render(line))
		}
	}
	// What narc could not check. Never let silence pass for health.
	for _, s := range r.Skipped {
		fmt.Printf("%s %s\n", dYellow.Render("·"), dDim.Render("skipped: "+s))
	}
}

// wrapJoin joins items with sep, breaking onto a new line before exceeding width.
// It only ever breaks *between* items, so the summary never splits a word the way
// a terminal's hard wrap does — it reads as laid out rather than as overflowed.
func wrapJoin(items []string, sep string, width int) []string {
	var lines []string
	cur := ""
	for _, it := range items {
		switch {
		case cur == "":
			cur = it
		case len(cur)+len(sep)+len(it) <= width:
			cur += sep + it
		default:
			lines = append(lines, cur)
			cur = it
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func countBySeverity(r *doctor.Report) (crit, warn, info int) {
	for _, f := range r.Findings {
		switch f.Severity {
		case doctor.Critical:
			crit++
		case doctor.Warning:
			warn++
		default:
			info++
		}
	}
	return
}

func summaryLine(crit, warn, info int) string {
	parts := []string{}
	if crit > 0 {
		parts = append(parts, dRed.Render(fmt.Sprintf("%d critical", crit)))
	}
	if warn > 0 {
		parts = append(parts, dWarning.Render(words.Count(warn, "warning")))
	}
	if info > 0 {
		parts = append(parts, dInfo.Render(words.Count(info, "note")))
	}
	lead := dRed.Render("⚠")
	if crit == 0 && warn == 0 {
		lead = dDim.Render("·")
	} else if crit == 0 {
		lead = dWarning.Render("⚠")
	}
	return lead + " " + strings.Join(parts, dDim.Render("  ·  "))
}

func severityBadge(s doctor.Severity) string {
	switch s {
	case doctor.Critical:
		return dCritical.Render("CRITICAL")
	case doctor.Warning:
		return dWarning.Render("WARNING ")
	default:
		return dInfo.Render("NOTE    ")
	}
}

// severityWord is how a terminal report names a severity. The lowest level is
// "info" in every package's JSON, and NOTE on screen — doctor said NOTE and nic
// and conflicts said INFO for the same level.
func severityWord(s fmt.Stringer) string {
	if w := s.String(); w != "INFO" {
		return w
	}
	return "NOTE"
}
