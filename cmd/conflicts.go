package cmd

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/conflict"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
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
		fmt.Fprint(os.Stderr, `usage: narc conflicts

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
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	ok, detail := conflict.Support()
	if !ok {
		return fmt.Errorf("narc conflicts: %s", detail)
	}

	loc := doctor.Locate()
	o := conflict.DefaultOptions()
	o.Interval = *interval
	o.Samples = *samples
	o.Iface, o.Subnet = loc.Iface, loc.Subnet
	o.LocalIPs = conflict.LocalIPv4()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rep := conflict.Collect(ctx, o)

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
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
		dCyan.Render(fmt.Sprintf("%d neighbour(s)", r.Neighbors)),
		dDim.Render(fmt.Sprintf("%d sample(s) over %s",
			r.Samples, r.Interval.Round(100*time.Millisecond))))

	if len(r.Findings) == 0 {
		fmt.Printf("\n%s %s\n", dGreen.Render("✓"), "no address conflicts on this segment")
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
				padRight(style.Render(f.Severity.String()), 9), f.Title)
			if f.Detail != "" {
				fmt.Printf("      %s\n", dDim.Render(f.Detail))
			}
			if f.Evidence != "" {
				fmt.Printf("      %s\n", dDim.Render("evidence: "+f.Evidence))
			}
			fmt.Printf("      %s %s\n", dRemedy.Render("→"), dRemedy.Render(f.Remedy))
		}
	}

	if len(r.Skipped) > 0 {
		fmt.Println()
		for _, s := range r.Skipped {
			fmt.Printf("%s %s\n", dDim.Render("·"), dDim.Render("not checked: "+s))
		}
	}
}
