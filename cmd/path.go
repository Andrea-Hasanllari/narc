package cmd

import (
	"context"
	"flag"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/path"
	"github.com/Andrea-Hasanllari/narc/internal/tui"
	"github.com/Andrea-Hasanllari/narc/internal/why"
	"github.com/Andrea-Hasanllari/narc/internal/words"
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
		only4     = fs.Bool("4", false, "walk the name's IPv4 address")
		only6     = fs.Bool("6", false, "walk the name's IPv6 address")
	)
	fs.Usage = func() {
		fmt.Fprintf(helpOut, `usage: narc path <host[:port]>

Walks the path to a target and reports three things the other commands can't see:

  hops        where packets actually go, and where they stop
  path MTU    the largest packet the path carries — and whether anything above
              it is being dropped silently, which hangs connections while
              every other layer reports perfect health
  resolvers   whether the configured nameservers agree about where the target is

A name is walked over the address family this host's applications try first
(IPv6 when there is a route for it), the same path `+"`narc why`"+` walks. -4 or -6
picks the other one.

No root needed: narc uses Linux's unprivileged ICMP and ICMPv6 sockets.

exit status: 0 clean · 1 something worth knowing · 2 the path is broken
             69 narc could not look

examples:
  narc path db-prod.corp.lan
  narc path 8.8.8.8 --no-mtu
  narc path -4 github.com
  narc path api.internal --json | jq '.mtu'

flags:
`)
		printFlags(fs)
	}

	var positional []string
	rest := args
	for {
		if err := parseFlags(fs, rest); err != nil {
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
		return usagef("need a target, e.g. `narc path db-prod.corp.lan`")
	}

	if len(positional) > 1 {
		return usagef("one target at a time (got %d: %s)", len(positional), strings.Join(positional, " "))
	}

	// Accept the same target grammar as `narc why` so the two are interchangeable
	// in muscle memory; the port is simply ignored here.
	target, err := why.ParseTarget(positional[0])
	if err != nil {
		return UsageError{err}
	}
	if *only4 && *only6 {
		return usagef("-4 and -6 together: pick one family")
	}
	ip := target.Host
	if !target.IsAddr {
		addrs, err := net.DefaultResolver.LookupHost(context.Background(), target.Host)
		if err != nil || len(addrs) == 0 {
			return fmt.Errorf("%s does not resolve: %w", target.Host, err)
		}
		ip, err = pickPathAddr(target.Host, addrs, *only4, *only6)
		if err != nil {
			return err
		}
	} else if p := net.ParseIP(ip); p != nil && ((*only4 && p.To4() == nil) || (*only6 && p.To4() != nil)) {
		return usagef("%s is an address; -4 and -6 only choose between a name's addresses", ip)
	}

	opts := path.DefaultOptions()
	opts.MaxHops = *maxHops
	opts.ProbeTimeout = *probeTO
	opts.ResolveNames = !*noResolve
	opts.SkipMTU = *noMTU
	opts.SkipHops = *noHops

	rep := path.Run(context.Background(), target.Host, ip, opts)

	if *jsonOut {
		if err := pathJSON.write(rep); err != nil {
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

// pickPathAddr chooses the address to walk: the requested family, or the one
// applications here would use.
func pickPathAddr(name string, addrs []string, only4, only6 bool) (string, error) {
	if !only4 && !only6 {
		return why.PreferredAddr(addrs), nil
	}
	for _, a := range addrs {
		p := net.ParseIP(a)
		if p == nil {
			continue
		}
		if (only4 && p.To4() != nil) || (only6 && p.To4() == nil) {
			return a, nil
		}
	}
	fam := "IPv4"
	if only6 {
		fam = "IPv6"
	}
	return "", fmt.Errorf("%s has no %s address (it resolves to %s)", name, fam, strings.Join(addrs, ", "))
}

// pathExitCode: 2 when the path is broken (it never arrived), 1 for things worth knowing that aren't outages.
func pathExitCode(r *path.Report) int {
	if len(r.Hops) > 0 && !r.Reached() {
		return 2
	}
	if r.MTU.Blackhole {
		return 1 // pings are one sign, and TCP was not asked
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
		dDim.Render(elapsedLabel(r.Elapsed)))

	if len(r.Hops) > 0 {
		fmt.Println()
		// The RTT goes before the host: addresses are of every width, and a
		// column of times after them never lined up.
		silent := 0
		for _, h := range r.Hops {
			ttl := dDim.Render(fmt.Sprintf("%3d", h.TTL))
			if h.Silent {
				fmt.Printf("%s   %s  %s\n", ttl, dDim.Render(padLeft("—", 8)), dDim.Render("* no answer"))
				silent++
				continue
			}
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
			line := fmt.Sprintf("%s %s %s  %s", ttl, mark, padLeft(tui.RTT(h.RTT, 10*time.Microsecond), 8), who)
			if h.Unreach != "" {
				line += "  " + dRed.Render(h.Unreach)
			}
			fmt.Println(line)
		}
		if silent > 0 && r.Reached() {
			fmt.Println()
			printWrapped(dDim.Render("* "), 2, "a router that doesn't answer probes — common, and harmless when the hops after it do", dDim)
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
			printWrapped(dYellow.Render("⚠")+" "+dLabel("MTU")+" ", 8, r.MTU.Detail, dYellow)
			printWrapped("      "+dRemedy.Render("→")+" ", 8, mtuRemedy(r.MTU), dRemedy)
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
			fmt.Printf("%s\n", dDim.Render(fmt.Sprintf("%s agree", words.Count(answering(r.Resolvers), "resolver"))))
		}
		if same, ok := sameAnswer(r.Resolvers); ok && !r.Disagree {
			// Agreement is one fact. The full list, once per resolver, was
			// twenty addresses for google.com saying nothing more.
			servers := make([]string, len(r.Resolvers))
			for i, a := range r.Resolvers {
				servers[i] = a.Server
			}
			fmt.Printf("      %s %s\n", dDim.Render(strings.Join(servers, ", ")+" →"), dDim.Render(addrSummary(same)))
		} else {
			for _, a := range r.Resolvers {
				what := strings.Join(a.Addrs, ", ")
				style := dDim
				if a.Err != "" {
					what, style = "no answer", dYellow
				}
				fmt.Printf("      %s %s\n", dDim.Render(a.Server+" →"), style.Render(what))
			}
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

// mtuRemedy is the fix line for a blackhole; see path.MTU.Remedy.
func mtuRemedy(m path.MTU) string { return m.Remedy() }

// sameAnswer returns the one address set every resolver gave, when they all
// answered and gave the same set.
func sameAnswer(as []path.ResolverAnswer) ([]string, bool) {
	if len(as) == 0 {
		return nil, false
	}
	key := func(a path.ResolverAnswer) string {
		v := append([]string(nil), a.Addrs...)
		sort.Strings(v)
		return strings.Join(v, ",")
	}
	first := key(as[0])
	for _, a := range as {
		if a.Err != "" || len(a.Addrs) == 0 || key(a) != first {
			return nil, false
		}
	}
	return as[0].Addrs, true
}

// addrSummary lists a few addresses in full and counts a long answer by
// family; --json has every one.
func addrSummary(addrs []string) string {
	if len(addrs) <= 3 {
		return strings.Join(addrs, ", ")
	}
	v4, v6 := 0, 0
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil && ip.To4() == nil {
			v6++
		} else {
			v4++
		}
	}
	var parts []string
	if v4 > 0 {
		parts = append(parts, words.Count(v4, "IPv4 address", "IPv4 addresses"))
	}
	if v6 > 0 {
		parts = append(parts, words.Count(v6, "IPv6 address", "IPv6 addresses"))
	}
	return strings.Join(parts, " · ") + " (all of them: --json)"
}

// elapsedLabel rounds a run time to what a person reads, without turning a
// 40 ms run into "0s".
func elapsedLabel(d time.Duration) string {
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(100 * time.Millisecond).String()
}
