package cmd

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/path"
	"github.com/Andrea-Hasanllari/narc/internal/why"
)

// Path implements `narc path <target>`: what's between here and there, and
// whether any of it is lying.
func Path(args []string) error {
	fs := flag.NewFlagSet("path", flag.ContinueOnError)
	var (
		jsonOut   = fs.Bool("json", false, "print JSON instead of the walk")
		maxHops   = fs.Int("max-hops", 30, "stop after this many hops")
		probeTO   = fs.Duration("probe-timeout", 800*time.Millisecond, "per-hop wait")
		noResolve = fs.Bool("no-resolve", false, "don't reverse-DNS the hops")
		noMTU     = fs.Bool("no-mtu", false, "skip the path-MTU probe")
		noHops    = fs.Bool("no-hops", false, "skip the hop walk, probe MTU only")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: narc path <host[:port]>

Walks the path to a target and reports three things the other commands can't see:

  hops        where packets actually go, and where they stop
  path MTU    the largest packet the path carries — and whether anything above
              it is being dropped *silently*, which hangs connections while
              every other layer reports perfect health
  resolvers   whether the configured nameservers agree about where the target is

No root needed: narc uses Linux's unprivileged ICMP socket.

exit status: 0 clean · 1 something worth knowing · 2 the path is broken

examples:
  narc path db-prod.corp.lan
  narc path 8.8.8.8 --no-mtu
  narc path api.internal --json | jq '.mtu'

flags:
`)
		fs.PrintDefaults()
	}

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
		return fmt.Errorf("need a target, e.g. `narc path db-prod.corp.lan`")
	}

	// Accept the same target grammar as `narc why` so the two are interchangeable
	// in muscle memory; the port is simply ignored here.
	target, err := why.ParseTarget(positional[0])
	if err != nil {
		return err
	}
	ip := target.Host
	if !target.IsAddr {
		addrs, err := net.DefaultResolver.LookupHost(context.Background(), target.Host)
		if err != nil || len(addrs) == 0 {
			return fmt.Errorf("%s does not resolve: %w", target.Host, err)
		}
		ip = addrs[0]
		for _, a := range addrs {
			if p := net.ParseIP(a); p != nil && p.To4() != nil {
				ip = a
				break
			}
		}
	}

	opts := path.DefaultOptions()
	opts.MaxHops = *maxHops
	opts.ProbeTimeout = *probeTO
	opts.ResolveNames = !*noResolve
	opts.SkipMTU = *noMTU
	opts.SkipHops = *noHops

	rep := path.Run(context.Background(), target.Host, ip, opts)

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	} else {
		printPath(rep)
	}

	if code := pathExitCode(rep); code != 0 {
		return ExitError{Code: code}
	}
	return nil
}

// pathExitCode: 2 when the path is broken (never arrived, or a blackhole is
// eating traffic), 1 for things worth knowing that aren't outages.
func pathExitCode(r *path.Report) int {
	if r.MTU.Blackhole {
		return 2
	}
	if len(r.Hops) > 0 && !r.Reached() {
		return 2
	}
	if r.Disagree {
		return 1
	}
	if len(r.Skipped) > 0 {
		return 1
	}
	return 0
}

func printPath(r *path.Report) {
	head := r.Target
	if r.IP != "" && r.IP != r.Target {
		head += dDim.Render(" → " + r.IP)
	}
	fmt.Printf("%s %s %s   %s\n",
		dTitle.Render("narc"), dDim.Render("· path ·"), dCyan.Render(head),
		dDim.Render(r.Elapsed.Round(100*time.Millisecond).String()))

	if len(r.Hops) > 0 {
		fmt.Println()
		for _, h := range r.Hops {
			switch {
			case h.Silent:
				fmt.Printf("%s %s\n", dDim.Render(fmt.Sprintf("%3d", h.TTL)), dDim.Render("*"))
			default:
				who := h.IP
				if h.Name != "" {
					who = h.Name + dDim.Render(" ("+h.IP+")")
				}
				mark := " "
				switch {
				case h.Unreach != "":
					mark = dRed.Render("✗")
				case h.Dest:
					mark = dGreen.Render("✓")
				}
				line := fmt.Sprintf("%s %s %s",
					dDim.Render(fmt.Sprintf("%3d", h.TTL)), mark, who)
				if h.Unreach != "" {
					line += "  " + dRed.Render(h.Unreach)
				}
				fmt.Printf("%s  %s\n", line, dDim.Render(h.RTT.Round(10*time.Microsecond).String()))
			}
		}
		if !r.Reached() {
			if last, ok := r.LastHop(); ok {
				fmt.Printf("\n%s %s\n", dRed.Render("✗"),
					fmt.Sprintf("packets stop after %s — that hop is the last thing that answered", dCyan.Render(last.IP)))
			} else {
				fmt.Printf("\n%s %s\n", dRed.Render("✗"), "nothing on the path answered at all")
			}
		}
	}

	// MTU
	if r.MTU.Probed || r.MTU.Detail != "" {
		fmt.Println()
		switch {
		case r.MTU.Blackhole:
			fmt.Printf("%s %s %s\n", dRed.Render("✗"), dLabel("MTU"), dRed.Render(r.MTU.Detail))
			fmt.Printf("      %s %s\n", dRemedy.Render("→"), dRemedy.Render(mtuRemedy(r.MTU)))
		case r.MTU.Signalled != 0 && r.MTU.Measured < r.MTU.Interface:
			fmt.Printf("%s %s %s\n", dYellow.Render("⚠"), dLabel("MTU"), dYellow.Render(r.MTU.Detail))
		default:
			fmt.Printf("%s %s %s\n", dGreen.Render("✓"), dLabel("MTU"), dDim.Render(r.MTU.Detail))
		}
	}

	// Resolvers
	if len(r.Resolvers) > 0 {
		fmt.Println()
		mark := dGreen.Render("✓")
		if r.Disagree {
			mark = dRed.Render("✗")
		}
		fmt.Printf("%s %s", mark, dLabel("DNS"))
		if r.Disagree {
			fmt.Printf("%s\n", dRed.Render("resolvers disagree about where "+r.Target+" is"))
		} else {
			fmt.Printf("%s\n", dDim.Render(fmt.Sprintf("%d resolver(s) agree", answering(r.Resolvers))))
		}
		for _, a := range r.Resolvers {
			what := strings.Join(a.Addrs, ", ")
			style := dDim
			if a.Err != "" {
				what, style = "no answer", dYellow
			}
			fmt.Printf("      %s %s\n", dDim.Render(a.Server+" →"), style.Render(what))
		}
		if r.Disagree {
			fmt.Printf("      %s %s\n", dRemedy.Render("→"), dRemedy.Render(
				"split-horizon DNS or a stale cache: clients get different answers depending on which resolver they hit"))
		}
	}

	for _, s := range r.Skipped {
		fmt.Printf("%s %s\n", dYellow.Render("·"), dDim.Render("skipped: "+s))
	}
}

func dLabel(s string) string { return dDim.Render(padRight(s, 5)) }

func answering(as []path.ResolverAnswer) int {
	n := 0
	for _, a := range as {
		if a.Err == "" && len(a.Addrs) > 0 {
			n++
		}
	}
	return n
}

// mtuRemedy is the fix line for a blackhole. Clamping MSS is the thing that
// actually works, because it makes the endpoints negotiate a size the path can
// carry instead of relying on an ICMP message that is being dropped.
func mtuRemedy(m path.MTU) string {
	return fmt.Sprintf("clamp MSS to the path: iptables -t mangle -A FORWARD -p tcp --syn "+
		"-j TCPMSS --set-mss %d   (or fix the filter that's dropping ICMP type 3 code 4)",
		m.Measured-40)
}
