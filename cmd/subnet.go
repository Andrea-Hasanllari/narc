// Package cmd wires narc's subcommands to their engines.
package cmd

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"narc/internal/scan"
	"narc/internal/tui"
)

// Subnet implements `narc subnet <CIDR>`: a live L2/L3 sweep dashboard.
func Subnet(args []string) error {
	fs := flag.NewFlagSet("subnet", flag.ContinueOnError)
	var (
		portsCsv    = fs.String("ports", "", "comma-separated TCP ports to probe (default: common set)")
		concurrency = fs.Int("c", 50, "max concurrent hosts")
		timeout     = fs.Duration("timeout", 700*time.Millisecond, "per-probe timeout")
		noPing      = fs.Bool("no-ping", false, "skip ICMP (TCP-only liveness)")
		noResolve   = fs.Bool("no-resolve", false, "skip hostname resolution (NetBIOS/mDNS/DNS)")
		resolver    = fs.String("resolver", "", "DNS server for PTR lookups, e.g. 8.8.8.8 (bypass local/router DNS)")
		jsonOut     = fs.Bool("json", false, "print JSON to stdout instead of the TUI")
		maxHosts    = fs.Int("max-hosts", scan.DefaultMaxHosts, "refuse a prefix covering more than this many addresses")
		noSnapshot  = fs.Bool("no-snapshot", false, "don't record this sweep to disk (see `narc snapshots`)")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: narc subnet [flags] <CIDR|IP>\n\nflags:\n")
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
		if err := rejectIgnoredFlags(fs, "--json", map[string]string{
			"no-snapshot": "--json never writes one; it prints the sweep and touches no state",
		}); err != nil {
			return err
		}
		return runJSON(cidr, opts)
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

func runJSON(cidr string, opts scan.Options) error {
	sc, err := scan.New(cidr, opts)
	if err != nil {
		return err
	}
	var hosts []scan.Host
	for h := range sc.Run(context.Background()) {
		if h.Alive {
			hosts = append(hosts, h)
		}
	}
	scan.Finalize(hosts)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(hosts)
}

func parsePorts(csv string) ([]int, error) {
	var out []int
	for _, p := range strings.Split(csv, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q", p)
		}
		out = append(out, n)
	}
	return out, nil
}
