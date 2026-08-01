package cmd

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"narc/internal/bundle"
	"narc/internal/conns"
	"narc/internal/doctor"
	"narc/internal/nic"
	"narc/internal/platform"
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
		fmt.Fprintf(os.Stderr, `usage: narc bundle [-o file]

Collects everything narc can determine about this machine and writes it to a
single compressed file — for the case narc was built for and can't finish alone:
a site with no analyst on hand and no way to reach one.

The technician gets one shot at collection. Whatever isn't gathered now is gone
until somebody drives back out, so the bundle records **what narc could not
determine** as prominently as what it found — an empty result and an unattempted
one look identical otherwise, and that ambiguity is what wastes the second visit.

Contents:
  summary.md      the narrative — read this first; written to be read cold,
                  by a person or a model, with evidence beside every conclusion
  manifest.json   provenance, what ran, and everything narc couldn't establish
  doctor.json     the ranked triage report
  nic.json        physical layer: wire errors, duplex, link flap
  conns.json      sockets, owning process and unit, anomalies
  caps.json       what this narc build could and couldn't do on this host

Redaction is ON by default and removes what identifies the site while keeping
what diagnoses it: private addresses and internal hostnames survive, public
addresses are masked, MACs keep their vendor half. Credentials are stripped
whether or not you redact.

exit status: 0 written · 1 written with gaps · 2 could not write

examples:
  narc bundle
  narc bundle -o /tmp/line3.tar.gz
  narc bundle -o - | ssh jump 'cat > line3.tar.gz'

flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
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
	if ok, detail := nic.Support(); !ok {
		b.Unknown("physical layer", detail, "run narc on the affected Linux host itself")
	} else {
		nopts := nic.DefaultOptions()
		nopts.Interval = 5 * time.Second
		nrep, err := nic.Run(ctx, nopts)
		if err == nil {
			err = b.AddJSON("nic.json", nrep)
		}
		b.Ran("nic", "nic.json", time.Since(t0), err)
		if err == nil {
			for _, s := range nrep.Skipped {
				b.Unknown("physical-layer check", s, "narc nic --interval 30s")
			}
			sum.Sections = append(sum.Sections, nicSection(nrep))
		}
	}

	// conns: sockets and their owners.
	t0 = time.Now()
	if ok, detail := conns.Support(); !ok {
		b.Unknown("socket table", detail, "run narc on the affected Linux host itself")
	} else {
		c, err := conns.Local(conns.DefaultOptions())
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
			sum.Sections = append(sum.Sections, connsSection(crep))
		}
	}

	// Things narc structurally cannot know from one unattended run. Saying so
	// is the point of the bundle: silence here reads as "fine".
	if os.Geteuid() != 0 {
		b.Unknown("sockets owned by other users' processes",
			"narc ran unprivileged, so /proc/<pid>/fd was unreadable for other users",
			"sudo narc bundle")
	}
	b.Unknown("subnet inventory",
		"narc bundle does not sweep the network — a sweep sends packets, which is not "+
			"always acceptable on a production or OT segment without asking first",
		"narc subnet <CIDR> --json")
	b.Unknown("historical baseline",
		"this is a single point in time; narc cannot say what changed unless a "+
			"previous sweep of the same network exists on this host",
		"narc log <CIDR>")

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
			return ExitError{Code: 2}
		}
		defer f.Close()
		w = f
	}
	if err := b.Write(w); err != nil {
		fmt.Fprintf(os.Stderr, "narc bundle: writing %s: %v\n", name, err)
		return ExitError{Code: 2}
	}

	if name != "-" {
		st, _ := os.Stat(name)
		size := ""
		if st != nil {
			size = fmt.Sprintf(" (%.0f KB)", float64(st.Size())/1024)
		}
		fmt.Printf("%s %s%s\n", dGreen.Render("✓"), name, dDim.Render(size))
		fmt.Printf("  %s\n", dDim.Render(fmt.Sprintf(
			"%d collector(s), %d finding(s), %d thing(s) narc could not determine",
			len(b.Manifest.Collectors), len(drep.Findings), len(b.Manifest.Unknowns))))
		fmt.Printf("  %s\n", dDim.Render("open summary.md first: tar xzf "+name+" && $PAGER narc-bundle/summary.md"))
	}

	if len(b.Manifest.Unknowns) > 0 {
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
		return fmt.Sprintf("**%d critical** and %d warning(s). Something is broken now; the critical items below carry the fix.", crit, warn)
	case warn > 0:
		return fmt.Sprintf("**%d warning(s)**, nothing critical. Degraded, or will break soon — act today rather than this second.", warn)
	default:
		return "**No faults found** in anything narc was able to check. Read the unknowns below before concluding the machine is healthy."
	}
}

func doctorSection(r *doctor.Report) bundle.Section {
	s := bundle.Section{Title: "Triage (doctor)"}
	s.Lead = fmt.Sprintf("Host %s, interface %s, subnet %s, gateway %s. %d check(s) passed.",
		nz(r.Host), nz(r.Iface), nz(r.Subnet), nz(r.Gateway), len(r.OK))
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
	s.Lead = fmt.Sprintf("%d interface(s), sampled over %s. Counters are judged as *change during the window*, not as lifetime totals.",
		len(r.Links), r.Interval.Round(time.Millisecond))
	for _, f := range r.Findings {
		s.Items = append(s.Items, bundle.Item{
			Severity: strings.ToLower(f.Severity.String()),
			Title:    f.Title, Detail: f.Detail, Evidence: f.Evidence, Remedy: f.Remedy,
		})
	}
	return s
}

func connsSection(r *conns.Report) bundle.Section {
	s := bundle.Section{Title: "Sockets (conns)"}
	s.Lead = fmt.Sprintf("%d socket(s), %d process(es) under pressure.", len(r.Sockets), len(r.Pressure))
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
