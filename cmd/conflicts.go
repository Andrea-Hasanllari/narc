package cmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/conflict"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// Conflicts implements `narc conflicts`: the self-inflicted wounds.
func Conflicts(args []string) error {
	fs := flag.NewFlagSet("conflicts", flag.ContinueOnError)
	var (
		jsonOut  = fs.Bool("json", false, "machine-readable")
		interval = fs.Duration("interval", 3*time.Second, "observation window")
		samples  = fs.Int("samples", 4, "ARP cache reads across the window")
	)
	fs.Usage = func() {
		fmt.Fprint(helpOut, `usage: narc conflicts

Finds the failures that present as "it's intermittent" and never point at their
own cause:

  duplicate IP      two devices answering for one address, so traffic goes to
                    whichever replied last. The classic result of configuring a
                    replacement from a photograph of the old one.
  stolen address    something else answering for an address this host owns
  netmask disagreement
                    a device on this wire using an address from another network:
                    someone's mask is wrong, or two networks share one segment
  shared MAC        one device answering for several addresses (often a router
                    doing proxy ARP — reported as a note, not an alarm)

Everything comes from the kernel ARP cache, which narc's own sweep populates.
No packets are sent. If the cache is empty there is nothing to check — run
`+"`narc subnet <CIDR>`"+` first.

narc samples the cache several times: a duplicate address flaps within seconds
because both devices answer every request, while a DHCP lease moving to a new
machine does not. Only what changes inside the window is reported, so last
Tuesday's reassignment stays invisible. A virtual address moving between MACs in
the VRRP/HSRP/CARP reserved ranges is reported as a failover, not a conflict.

exit status: 0 clean · 1 worth knowing · 2 an address conflict

examples:
  narc conflicts
  narc conflicts --interval 10s      # catch a slower flap
  narc conflicts --json | jq '.findings[] | select(.kind=="duplicate-ip")'

flags:
`)
		printFlags(fs)
	}
	if err := parseNoArgs(fs, args, "it watches the network this host is on"); err != nil {
		return err
	}

	ok, detail := conflict.Support()
	if !ok {
		return errors.New(detail)
	}

	loc := doctor.Locate()
	o := conflict.DefaultOptions()
	o.Interval = *interval
	o.Samples = *samples
	o.Iface, o.Subnet = loc.Iface, loc.Subnet
	o.OnLink = doctor.OnLinkRoutes(loc.Iface)
	o.LocalIPs = conflict.LocalIPv4()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rep := conflict.Collect(ctx, o)

	if *jsonOut {
		if err := conflictsJSON.write(rep); err != nil {
			return err
		}
	} else {
		printConflicts(rep)
	}

	switch worst, any := rep.Worst(); {
	case any && worst == conflict.Critical:
		return ExitError{Code: 2}
	case any && worst == conflict.Warning:
		return ExitError{Code: 1}
	case len(rep.Skipped) > 0:
		return ExitError{Code: 1}
	}
	return nil
}

func printConflicts(r *conflict.Report) {
	fmt.Printf("%s %s %s   %s\n",
		dTitle.Render("narc"), dDim.Render("· conflicts ·"),
		dCyan.Render(words.Count(r.Neighbors, "neighbour")),
		dDim.Render(fmt.Sprintf("%s over %s",
			words.Count(r.Samples, "sample"), r.Interval.Round(100*time.Millisecond))))

	if len(r.Findings) == 0 {
		// The check is as wide as the ARP cache, and the cache holds only
		// the devices this host has exchanged traffic with — one, the
		// router, on a quiet laptop. "No conflicts on this segment" from
		// one entry was a clean bill for devices narc never saw.
		fmt.Printf("\n%s no address conflicts among the %s this host has talked to\n",
			dGreen.Render("✓"), words.Count(r.Neighbors, "neighbour"))
		printWrapped("  ", 2, "the ARP cache only holds devices this host has exchanged traffic with; "+
			"to check the whole segment, fill it with `narc subnet <CIDR>` (sends packets), then run this again", dDim)
	} else {
		fmt.Println()
		for i, f := range r.Findings {
			mark, style := dDim.Render("·"), dDim
			switch f.Severity {
			case conflict.Critical:
				mark, style = dRed.Render("✗"), dRed
			case conflict.Warning:
				mark, style = dYellow.Render("⚠"), dYellow
			}
			fmt.Printf("%2d  %s %s %s\n", i+1, mark,
				padRight(style.Render(severityWord(f.Severity)), 9), f.Title)
			if f.Detail != "" {
				printWrapped("      ", 6, f.Detail, dDim)
			}
			if f.Evidence != "" {
				fmt.Printf("      %s\n", dDim.Render("evidence: "+f.Evidence))
			}
			printWrapped("      "+dRemedy.Render("→")+" ", 8, f.Remedy, dRemedy)
		}
	}

	if len(r.Skipped) > 0 {
		fmt.Println()
		for _, s := range r.Skipped {
			fmt.Printf("%s %s\n", dDim.Render("·"), dDim.Render("not checked: "+s))
		}
	}
}
