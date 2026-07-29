// narc — Network Analysis & Reconnaissance Console.
// The tool that snitches on your network.
package main

import (
	"fmt"
	"os"

	"narc/cmd"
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

	var err error
	switch os.Args[1] {
	case "subnet":
		err = cmd.Subnet(os.Args[2:])
	case "db":
		err = cmd.DB(os.Args[2:])
	case "conns":
		err = cmd.Conns(os.Args[2:])
	case "caps":
		err = cmd.Caps(os.Args[2:])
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

	if err != nil {
		fmt.Fprintf(os.Stderr, "narc: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `narc — Network Analysis & Reconnaissance Console

usage: narc <command> [args]

commands:
  subnet <CIDR|IP>   live L2/L3 sweep dashboard (ICMP + TCP + DNS + ARP)
  db <engine> <conn> database-health report (sessions, locks, repl) — read-only
                     engines: pg · mysql · mssql   (--watch for a live panel)
  conns              socket/connection inspector — owning process + anomalies
                     (CLOSE_WAIT pileups, port exhaustion, SYN storms) — read-only
                     (--watch for a live panel)
  caps               what this build can do on this host, and what it can't
  version            print version
  help               this help

examples:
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
