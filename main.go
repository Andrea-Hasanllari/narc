// narc — Network Analysis & Reconnaissance Console.
// The tool that snitches on your network.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime/debug"

	"github.com/Andrea-Hasanllari/narc/cmd"
)

// version is stamped at build time by build.sh:
//
//	go build -ldflags "-X main.version=$(git describe --tags --always --dirty)"
var version = "dev"

// commands maps each subcommand to its entry point. It is the single list:
// dispatch, `narc help <command>` and the did-you-mean suggestion all read it,
// so a command cannot exist for one and not the others.
var commands = map[string]func([]string) error{
	"ui":        cmd.App,
	"doctor":    cmd.Doctor,
	"why":       cmd.Why,
	"path":      cmd.Path,
	"nic":       cmd.Nic,
	"subnet":    cmd.Subnet,
	"db":        cmd.DB,
	"conns":     cmd.Conns,
	"ot":        cmd.OTProbe,
	"timeline":  cmd.Timeline,
	"compare":   cmd.Compare,
	"conflicts": cmd.Conflicts,
	"baseline":  cmd.Baseline,
	"drift":     cmd.Drift,
	"bundle":    cmd.Bundle,
	"caps":      cmd.Caps,
	"snapshots": cmd.Snapshots,
	"log":       cmd.Log,
	"diff":      cmd.Diff,
}

func main() {
	if len(os.Args) < 2 {
		// On a terminal, bare `narc` is the live console. Anywhere else —
		// a script, a pipe — it is the usage on stderr, and a usage error.
		if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			os.Args = append(os.Args, "ui")
		} else {
			usage(os.Stderr)
			os.Exit(cmd.ExitUsage)
		}
	}

	// The build stamp lives in this package so `-X main.version` keeps working;
	// commands that record it into an artefact read cmd.Version.
	version = buildVersion(version)
	cmd.Version = version

	name, args := os.Args[1], os.Args[2:]
	switch name {
	case "version", "-v", "--version":
		fmt.Printf("narc %s\n", version)
		return
	case "help", "-h", "--help":
		// Help that was asked for is output: stdout, so it pipes into less.
		// `narc help why` is the same question as `narc why --help`.
		cmd.HelpRequested()
		if len(args) == 0 {
			usage(os.Stdout)
			return
		}
		name, args = args[0], []string{"--help"}
	}

	run, ok := commands[name]
	if !ok {
		fmt.Fprintf(os.Stderr, "narc: unknown command %q", name)
		if guess := cmd.Nearest(name, commandNames()); guess != "" {
			fmt.Fprintf(os.Stderr, " — did you mean %q?", guess)
		}
		fmt.Fprint(os.Stderr, "\n      run `narc help` for the list\n")
		os.Exit(cmd.ExitUsage)
	}
	err := run(args)

	// Asking for help is not a failure. The flag package reports it as an
	// error so the command stops, and narc used to pass that on: `narc doctor
	// -h` printed the help, then "narc: flag: help requested", and exited 1.
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	// A command may ask for a specific exit status instead of failing: `narc
	// doctor` uses 1 for warnings and 2 for critical so cron and CI can branch
	// on severity. It has already printed its report, so say nothing more.
	var exit cmd.ExitError
	if errors.As(err, &exit) {
		os.Exit(exit.Code)
	}
	// A mistake in the command line: one line, where to look, and an exit
	// status no verdict uses, so cron can't read a typo as "warnings".
	var bad cmd.UsageError
	if errors.As(err, &bad) {
		fmt.Fprintf(os.Stderr, "narc %s: %v\n      see `narc %s --help`\n", name, err, name)
		os.Exit(cmd.ExitUsage)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "narc: %v\n", err)
		os.Exit(1)
	}
}

// buildVersion fills in the version when the build did not stamp one. `go
// build` and `go install` never pass -X main.version, so every source build
// used to call itself "dev" — and wrote "dev" into its baselines and bundles,
// which is no provenance at all. Go records what it knows: a released module
// version for `go install …@v1.2.3`, and the commit for a build from a clone.
func buildVersion(stamped string) string {
	if stamped != "dev" {
		return stamped
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return stamped
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" && !pseudoVersion.MatchString(v) {
		return v
	}
	var rev, dirty string
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				dirty = "+dirty"
			}
		}
	}
	if len(rev) >= 7 {
		return "dev-" + rev[:7] + dirty
	}
	return stamped
}

// pseudoVersion matches the version Go invents for an untagged commit
// (v0.0.0-20261127195410-6f51e3d43429); the commit says the same, shorter.
var pseudoVersion = regexp.MustCompile(`-(0\.)?\d{14}-[0-9a-f]{12}`)

func commandNames() []string {
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	return names
}

func usage(w io.Writer) {
	fmt.Fprint(w, `narc — Network Analysis & Reconnaissance Console

usage: narc <command> [args]

commands:
  (none)             on a terminal: the live console — Doctor, Hosts, Conns, and
                     'why' on any row. Same as 'narc ui'
  doctor             triage this host + network: what's wrong, and the fix for each
                     (start here) — exit 0 clean · 1 warnings · 2 critical
  why <host[:port]>  walk every layer to one destination — name, route, port,
                     TLS, app, dependency — and name the one that broke
  path <host>        hops, real path MTU (incl. silent blackholes), and whether
                     the resolvers agree — no root needed
  nic                the physical layer every other command sits on: wire
                     errors, duplex mismatch, link flap — no root needed
  subnet <CIDR|IP>   live L2/L3 sweep dashboard (ICMP + TCP + DNS + ARP)
  db <engine> <conn> database-health report (sessions, locks, repl) — read-only
                     engines: pg · mysql · mssql   (--watch for a live panel)
  conns              socket/connection inspector — owning process + anomalies
                     (CLOSE_WAIT pileups, port exhaustion, SYN storms) — read-only
                     (--watch for a live panel)
  ot <host> --yes    ask industrial devices to identify themselves (Modbus,
                     EtherNet/IP, OPC UA) — read-only, opt-in, never from doctor
  timeline           every dated thing narc recorded — sweeps and baselines —
                     newest first, on one axis
  compare <a> <b>    diff two machines' baselines — the working one against
                     the broken one
  conflicts          duplicate IPs, stolen addresses, netmask disagreements —
                     the "it's intermittent" faults, from the ARP cache
  baseline           record this machine's posture while it's known good
  drift              what changed since the baseline — appeared, vanished,
                     changed identity (never reachability flap)
  bundle             everything narc can determine, in one emailable file —
                     including what it could NOT determine
  caps               what this build can do on this host, and what it can't
  log [CIDR]         the stored sweeps for a network (default: this one), and
                     what changed at each
  diff [CIDR] [a b]  the full difference between two stored sweeps
  snapshots          list, prune or purge the sweep history narc stores on disk
                     (it holds hostnames and MACs — see 'narc snapshots')
  version            print version
  help               this help

examples:
  narc doctor
  narc doctor --json | jq '.findings[] | select(.severity=="critical")'
  narc why db-prod.corp.lan:5432
  narc why 10.0.0.5
  narc why https://api.internal --every 30s     # print only when it changes
  narc path db-prod.corp.lan
  narc log 192.168.1.0/24
  narc diff 192.168.1.0/24 24h latest
  narc subnet 192.168.1.0/24
  narc subnet 10.0.0.0/24 --ports 22,443,3306
  narc subnet 10.0.0.5 --json
  narc db pg postgres://user:pass@host:5432/db?sslmode=disable
  narc db mysql mysql://user:pass@host:3306/db --watch
  narc conns
  narc conns --flagged --json
  sudo narc conns --watch     # root also names other users' processes

no root needed where net.ipv4.ping_group_range allows ICMP (most distributions).
root adds other users' processes to conns and OS fingerprinting to subnet.
narc targets Linux; run 'narc caps' to see what's available on this host.
`)
}
