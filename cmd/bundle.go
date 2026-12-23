package cmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/baseline"
	"github.com/Andrea-Hasanllari/narc/internal/bundle"
	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/nic"
	"github.com/Andrea-Hasanllari/narc/internal/platform"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// Bundle implements `narc bundle`: everything narc can find out about this
// machine, in one file somebody can email off a plant floor.
func Bundle(args []string) error {
	fs := flag.NewFlagSet("bundle", flag.ContinueOnError)
	var (
		out      = fs.String("o", "", "output file (default narc-bundle-<host>-<timestamp>.tar.gz; \"-\" for stdout)")
		noRedact = fs.Bool("no-redact", false, "include addresses and MACs verbatim (credentials are stripped either way)")
		timeout  = fs.Duration("timeout", 30*time.Second, "whole-run budget")
	)
	fs.Usage = func() {
		fmt.Fprintf(helpOut, `usage: narc bundle [-o file]

Collects everything narc can determine about this machine and writes it to a
single compressed file — for the case narc was built for and can't finish alone:
a site with no analyst on hand and no way to reach one.

The technician gets one shot at collection. Whatever isn't gathered now is gone
until somebody drives back out, so the bundle records what narc could not
determine as prominently as what it found — an empty result and an unattempted
one look identical otherwise, and that ambiguity is what wastes the second visit.

Contents:
  summary.md      the narrative — read this first; written to be read cold,
                  by a person or a model, with evidence beside every conclusion
  manifest.json   provenance, what ran, and everything narc couldn't establish
  doctor.json     the ranked triage report
  nic.json        physical layer: wire errors, duplex, link flap
  conns.json      sockets, owning process and unit, anomalies
  caps.json       what this narc build could and couldn't do on this host
  drift.json      what changed since the baseline (when one is stored)

Redaction is ON by default and removes what identifies the site while keeping
what diagnoses it: private addresses and internal hostnames survive, public
addresses are masked, MACs keep their vendor half. Credentials are stripped
whether or not you redact.

exit status: 0 written · 1 written with gaps · 69 could not write
(a gap is something narc tried to establish and couldn't; that the bundle never
sweeps the network is listed in it, and is not a gap)

examples:
  narc bundle
  narc bundle -o /tmp/line3.tar.gz
  narc bundle -o - | ssh jump 'cat > line3.tar.gz'

flags:
`)
		printFlags(fs)
	}
	if err := parseNoArgs(fs, args, "it collects from this host. To name the file: -o <file>"); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	host, _ := os.Hostname()
	b := bundle.New(Version, host, !*noRedact)
	b.Manifest.OS, b.Manifest.Arch = runtime.GOOS, runtime.GOARCH

	sum := bundle.Summary{
		Host: host, Version: Version, Collected: time.Now(),
		Redacted: !*noRedact, Policy: b.Manifest.Redaction,
	}

	// Capabilities first: every later gap is easier to read once you know what
	// this narc could do on this host in the first place.
	caps := platform.Capabilities()
	_ = b.AddJSON("caps.json", caps)
	b.Ran("caps", "caps.json", 0, nil)
	for _, c := range caps {
		if !c.Available {
			b.Unknown(c.Name, c.Detail+" — "+c.Impact, capFix(c.Name))
		}
	}

	// doctor carries the verdict and already tracks its own skipped checks.
	t0 := time.Now()
	dopts := doctor.DefaultOptions()
	drep := doctor.Run(ctx, dopts)
	derr := b.AddJSON("doctor.json", drep)
	b.Ran("doctor", "doctor.json", time.Since(t0), derr)
	for _, s := range drep.Skipped {
		b.Unknown("doctor check", s, "")
	}
	sum.Verdict = verdictLine(drep)
	sum.Sections = append(sum.Sections, doctorSection(drep))

	// nic: the physical layer. Given a whole-run budget of 30s, a longer sample
	// than the interactive default is affordable and catches more — this is the
	// one collection that cannot be repeated cheaply from off-site.
	t0 = time.Now()
	var links []nic.Link
	if ok, detail := nic.Support(); !ok {
		b.Unknown("physical layer", detail, "run narc on the affected Linux host itself")
	} else {
		nopts := nic.DefaultOptions()
		nopts.Interval = 5 * time.Second
		nopts.DefaultIfaces = doctor.DefaultIfaces()
		nrep, err := nic.Run(ctx, nopts)
		if err == nil {
			err = b.AddJSON("nic.json", nrep)
		}
		b.Ran("nic", "nic.json", time.Since(t0), err)
		if err == nil {
			links = nrep.Links
			for _, s := range nrep.Skipped {
				b.Unknown("physical-layer check", s, "narc nic --interval 30s")
			}
			sum.Sections = append(sum.Sections, nicSection(nrep))
		}
	}

	// conns: sockets and their owners. Listeners are included because the
	// exposure surface — what this machine is accepting connections on — is one
	// of the first things an off-site reader wants, and it is what drift below
	// compares against.
	t0 = time.Now()
	var sockets []conns.Socket
	if ok, detail := conns.Support(); !ok {
		b.Unknown("socket table", detail, "run narc on the affected Linux host itself")
	} else {
		copts := conns.DefaultOptions()
		copts.IncludeListen = true
		copts.IncludeUDP = true
		c, err := conns.Local(copts)
		var crep *conns.Report
		if err == nil {
			defer c.Close()
			crep, err = c.Collect(ctx)
		}
		if err == nil {
			err = b.AddJSON("conns.json", crep)
		}
		b.Ran("conns", "conns.json", time.Since(t0), err)
		if err == nil {
			sockets = crep.Sockets
			sum.Sections = append(sum.Sections, connsSection(crep))
		}
	}

	// drift: what changed since this machine was known good. This is the one
	// section that can turn a bundle full of plausible-looking facts into an
	// answer, because on a static network the thing that changed is usually the
	// thing that broke.
	t0 = time.Now()
	if base, err := baseline.Load(baseline.DefaultName); err != nil && !errors.Is(err, baseline.ErrNone) {
		b.Unknown("what changed since this machine was known good", err.Error(),
			"narc baseline save --force   (replaces it, once the machine is known to work)")
	} else if err != nil {
		b.Unknown("what changed since this machine was known good",
			"no baseline is stored on this host, so narc can only describe the present",
			"narc baseline save   (run it while the machine is working, not during the outage)")
	} else {
		// No sweep here, for the same reason bundle never sweeps. Host-level
		// drift is recorded as unchecked inside the report.
		now := baseline.Capture(base.Name, "", base.Host, "", links, sockets, "", nil)
		if links == nil {
			now.Unread = append(now.Unread, baseline.PartLinks)
			now.Limits = append(now.Limits, "the interfaces were not collected in this run")
		}
		if sockets == nil {
			now.Unread = append(now.Unread, "tcp", "tcp6", "udp", "udp6")
			now.Limits = append(now.Limits, "the sockets were not collected in this run")
		}
		drep := base.CompareCaptured(now)
		err := b.AddJSON("drift.json", drep)
		b.Ran("drift", "drift.json", time.Since(t0), err)
		if err == nil {
			for _, u := range drep.Unchecked {
				b.Unknown("drift comparison", u, "")
			}
			sum.Sections = append(sum.Sections, driftSection(drep, base))
		}
	}

	// Things narc structurally cannot know from one unattended run. Saying so
	// is the point of the bundle: silence here reads as "fine".
	if os.Geteuid() != 0 {
		b.Unknown("sockets owned by other users' processes",
			"narc ran unprivileged, so /proc/<pid>/fd was unreadable for other users",
			"sudo narc bundle")
	}
	// Everything listed so far is something this run tried to establish and
	// couldn't, which is what exit 1 means. The subnet inventory below is
	// listed for the reader but missing by design, on every run: counting
	// it made exit 0 unreachable, so a script could never tell "written"
	// from "written with gaps".
	gaps := len(b.Manifest.Unknowns)
	b.Unknown("subnet inventory",
		"narc bundle does not sweep the network — a sweep sends packets, which is not "+
			"always acceptable on a production or OT segment without asking first",
		"narc subnet <CIDR> --json")

	sum.Unknowns = b.Manifest.Unknowns
	b.AddText("summary.md", sum.Render())

	w := os.Stdout
	name := *out
	if name == "" {
		name = fmt.Sprintf("narc-bundle-%s-%s.tar.gz",
			sanitise(host), time.Now().Format("20060102-150405"))
	}
	if name != "-" {
		f, err := os.Create(name)
		if err != nil {
			// ExitError is silent by design — main prints nothing for it — so a
			// failure to write the one artefact this command exists to produce
			// has to announce itself here.
			fmt.Fprintf(os.Stderr, "narc bundle: cannot create %s: %v\n", name, err)
			return ExitError{Code: ExitFailed}
		}
		defer f.Close()
		w = f
	}
	if err := b.Write(w); err != nil {
		fmt.Fprintf(os.Stderr, "narc bundle: writing %s: %v\n", name, err)
		return ExitError{Code: ExitFailed}
	}

	if name != "-" {
		st, _ := os.Stat(name)
		size := ""
		if st != nil {
			size = fmt.Sprintf(" (%.0f KB)", float64(st.Size())/1024)
		}
		fmt.Printf("%s %s%s\n", dGreen.Render("✓"), name, dDim.Render(size))
		fmt.Printf("  %s\n", dDim.Render(fmt.Sprintf(
			"%s, %s, %s narc could not determine",
			words.Count(len(b.Manifest.Collectors), "collector"), words.Count(len(drep.Findings), "finding"),
			words.Count(len(b.Manifest.Unknowns), "thing"))))
		fmt.Printf("  %s\n", dDim.Render("open summary.md first: tar xzf "+name+" && ${PAGER:-less} narc-bundle/summary.md"))
	}

	if gaps > 0 {
		return ExitError{Code: 1}
	}
	return nil
}

func verdictLine(r *doctor.Report) string {
	var crit, warn int
	for _, f := range r.Findings {
		switch f.Severity {
		case doctor.Critical:
			crit++
		case doctor.Warning:
			warn++
		}
	}
	switch {
	case crit > 0:
		return fmt.Sprintf("**%d critical** and %s. Something is broken now; the critical items below carry the fix.", crit, words.Count(warn, "warning"))
	case warn > 0:
		return fmt.Sprintf("**%s**, nothing critical. Degraded, or will break soon — act today rather than this second.", words.Count(warn, "warning"))
	default:
		return "**No faults found** in anything narc was able to check. Read the unknowns below before concluding the machine is healthy."
	}
}

func doctorSection(r *doctor.Report) bundle.Section {
	s := bundle.Section{Title: "Triage (doctor)"}
	s.Lead = fmt.Sprintf("Host %s, interface %s, subnet %s, gateway %s. %s passed.",
		nz(r.Host), nz(r.Iface), nz(r.Subnet), nz(r.Gateway), words.Count(len(r.OK), "check"))
	for _, f := range r.Findings {
		s.Items = append(s.Items, bundle.Item{
			Severity: strings.ToLower(f.Severity.String()),
			Title:    f.Title, Detail: f.Detail, Remedy: f.Remedy,
		})
	}
	return s
}

func nicSection(r *nic.Report) bundle.Section {
	s := bundle.Section{Title: "Physical layer (nic)"}
	s.Lead = fmt.Sprintf("%s, sampled over %s. Counters are judged as *change during the window*, not as lifetime totals.",
		words.Count(len(r.Links), "interface"), r.Interval.Round(time.Millisecond))
	for _, f := range r.Findings {
		s.Items = append(s.Items, bundle.Item{
			Severity: strings.ToLower(f.Severity.String()),
			Title:    f.Title, Detail: f.Detail, Evidence: f.Evidence, Remedy: f.Remedy,
		})
	}
	return s
}

func driftSection(r *baseline.Report, b *baseline.Baseline) bundle.Section {
	s := bundle.Section{Title: "Drift since the baseline"}
	s.Lead = fmt.Sprintf("Compared against baseline %q, taken %s%s. %s.",
		r.Baseline, r.Age, noteSuffix(b), words.Count(len(r.Changes), "difference"))
	if len(r.Changes) == 0 {
		s.Lead += " Nothing has changed in what narc compared."
		if len(r.Unchecked) > 0 {
			s.Lead += fmt.Sprintf(" Not compared: %s.", strings.Join(r.Unchecked, "; "))
		}
	}
	for _, c := range r.Changes {
		s.Items = append(s.Items, bundle.Item{
			// Drift is a fact, not a severity: whether a new listening port is
			// benign is the reader's call, and narc marking it "critical" would
			// be guessing at something it cannot know.
			Severity: string(c.Kind),
			Title:    c.Area + ": " + c.Subject,
			Detail:   c.Detail,
			Evidence: c.Why,
		})
	}
	return s
}

func noteSuffix(b *baseline.Baseline) string {
	if b.Note == "" {
		return ""
	}
	return " (" + b.Note + ")"
}

func connsSection(r *conns.Report) bundle.Section {
	s := bundle.Section{Title: "Sockets (conns)"}
	s.Lead = fmt.Sprintf("%s, %s under pressure.", words.Count(len(r.Sockets), "socket"), words.Count(len(r.Pressure), "process", "processes"))
	for _, p := range r.Pressure {
		s.Items = append(s.Items, bundle.Item{
			Severity: "warning",
			Title:    fmt.Sprintf("%s(%d) — %d sockets %v", p.Process, p.PID, p.Total, p.Flags),
			Remedy:   p.Remedy,
		})
	}
	return s
}

// capFix maps a missing capability to the thing that would restore it, so the
// unknowns section says how to close each gap rather than only naming it.
func capFix(name string) string {
	switch name {
	case "icmp":
		return "sudo narc bundle, or sysctl -w net.ipv4.ping_group_range='0 2147483647'"
	case "service-version":
		return "install nmap on the host and re-run"
	case "link-counters", "socket-inspection", "mac-attribution", "path-walk":
		return "run narc on the affected Linux host itself"
	}
	return ""
}

func nz(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// sanitise keeps a hostname usable as a filename on any platform someone might
// copy this bundle onto.
func sanitise(s string) string {
	if s == "" {
		return "host"
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}, s)
}
