// narc — Network Analysis & Reconnaissance Console.
// The tool that snitches on your network.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/Andrea-Hasanllari/narc/cmd"
)

// version is stamped at build time by build.sh:
//
//	go build -ldflags "-X main.version=$(git describe --tags --always --dirty)"
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	// The build stamp lives in this package so `-X main.version` keeps working;
	// commands that record it into an artefact read cmd.Version.
	cmd.Version = version

	var err error
	switch os.Args[1] {
	case "doctor":
		err = cmd.Doctor(os.Args[2:])
	case "why":
		err = cmd.Why(os.Args[2:])
	case "path":
		err = cmd.Path(os.Args[2:])
	case "nic":
		err = cmd.Nic(os.Args[2:])
	case "subnet":
		err = cmd.Subnet(os.Args[2:])
	case "db":
		err = cmd.DB(os.Args[2:])
	case "conns":
		err = cmd.Conns(os.Args[2:])
	case "ot":
		err = cmd.OTProbe(os.Args[2:])
	case "timeline":
		err = cmd.Timeline(os.Args[2:])
	case "compare":
		err = cmd.Compare(os.Args[2:])
	case "conflicts":
		err = cmd.Conflicts(os.Args[2:])
	case "baseline":
		err = cmd.Baseline(os.Args[2:])
	case "drift":
		err = cmd.Drift(os.Args[2:])
	case "bundle":
		err = cmd.Bundle(os.Args[2:])
	case "caps":
		err = cmd.Caps(os.Args[2:])
	case "snapshots":
		err = cmd.Snapshots(os.Args[2:])
	case "log":
		err = cmd.Log(os.Args[2:])
	case "diff":
		err = cmd.Diff(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("narc %s\n", version)
		return
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "narc: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	// A command may ask for a specific exit status instead of failing: `narc
	// doctor` uses 1 for warnings and 2 for critical so cron and CI can branch
	// on severity. It has already printed its report, so say nothing more.
	var exit cmd.ExitError
	if errors.As(err, &exit) {
		os.Exit(exit.Code)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "narc: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `narc — Network Analysis & Reconnaissance Console

usage: narc <command> [args]

commands:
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
  log <CIDR>         the stored sweeps for a network, and what changed at each
  diff <CIDR> [a b]  the full difference between two stored sweeps
  snapshots          list, prune or purge the sweep history narc stores on disk
                     (it holds hostnames and MACs — see 'narc snapshots')
  version            print version
  help               this help

examples:
  sudo narc doctor
  narc doctor --json | jq '.findings[] | select(.severity=="critical")'
  narc why db-prod.corp.lan:5432
  narc why 10.0.0.5
  narc path db-prod.corp.lan
  narc log 192.168.1.0/24
  narc diff 192.168.1.0/24 24h latest
  sudo narc subnet 192.168.1.0/24
  sudo narc subnet 10.0.0.0/24 --ports 22,443,3306
  narc subnet 10.0.0.5 --json
  narc db pg postgres://user:pass@host:5432/db?sslmode=disable
  narc db mysql mysql://user:pass@host:3306/db --watch
  sudo narc conns
  narc conns --flagged --json
  sudo narc conns --watch

run as root for ICMP/ARP (raw sockets) and full socket→process attribution.
narc targets Linux; run 'narc caps' to see what's available on this host.
`)
}
