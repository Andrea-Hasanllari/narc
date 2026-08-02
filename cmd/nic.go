package cmd

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/Andrea-Hasanllari/narc/internal/nic"
)

// Nic implements `narc nic`: the physical layer, which every other narc command
// sits on top of and none of them can see.
func Nic(args []string) error {
	fs := flag.NewFlagSet("nic", flag.ContinueOnError)
	var (
		jsonOut  = fs.Bool("json", false, "print JSON instead of the table")
		interval = fs.Duration("interval", 2*time.Second, "time between the two samples; 0 = lifetime totals only")
		all      = fs.Bool("all", false, "include loopback and virtual interfaces")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: narc nic

Reads the interface counters underneath every other narc command and names the
physical faults they imply:

  wire errors      CRC / frame / length errors — a damaged cable, a bad
                   connector or transceiver, or electrical interference. TCP
                   retransmits around these, so the application sees stalls
                   and latency while every other layer reports perfect health.
  duplex mismatch  late collisions, which cannot occur on a correctly
                   negotiated link. Works while idle, collapses under load.
  host drops       frames arrived intact and this machine lost them — a ring
                   buffer or CPU problem, not a cabling one. Different fix.
  link flap        the link went down and up while narc watched.

narc samples twice and judges the *change*, because a lifetime counter that
stopped moving a year ago looks identical to one moving right now. Totals are
reported as context, never as the finding.

No root needed: everything here is a small text file under /sys/class/net.

exit status: 0 clean · 1 something worth knowing · 2 a physical fault

examples:
  narc nic
  narc nic --interval 10s        # a longer window catches intermittent faults
  narc nic --json | jq '.findings[] | select(.severity=="critical")'

flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	ok, detail := nic.Support()
	if !ok {
		return fmt.Errorf("narc nic: %s", detail)
	}

	opts := nic.DefaultOptions()
	opts.Interval = *interval
	opts.All = *all

	// The sampling window is a deliberate wait, so Ctrl-C during it must hand
	// back what the first sample supports rather than killing the process with
	// nothing printed — the same reasoning as ⑰ on `subnet --json`.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rep, err := nic.Run(ctx, opts)
	if err != nil {
		return err
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	} else {
		printNic(rep)
	}

	if code := nicExitCode(rep); code != 0 {
		return ExitError{Code: code}
	}
	return nil
}

// nicExitCode: 2 for a physical fault, 1 for anything else worth a look.
func nicExitCode(r *nic.Report) int {
	worst, any := r.Worst()
	if !any {
		if len(r.Skipped) > 0 {
			return 1
		}
		return 0
	}
	switch worst {
	case nic.Critical:
		return 2
	case nic.Warning:
		return 1
	}
	if len(r.Skipped) > 0 {
		return 1
	}
	return 0
}

func printNic(r *nic.Report) {
	head := r.Host
	window := "totals only"
	if r.Interval > 0 {
		window = "sampled over " + r.Interval.Round(100*time.Millisecond).String()
	}
	fmt.Printf("%s %s %s   %s\n",
		dTitle.Render("narc"), dDim.Render("· nic ·"), dCyan.Render(head), dDim.Render(window))

	fmt.Println()
	// Columns are padded with padRight, not %-Ns: these cells carry lipgloss
	// styling, and a width computed over escape bytes misaligns every column to
	// the right of the first coloured one.
	fmt.Printf("%s\n", dDim.Render(fmt.Sprintf("%-12s %-10s %-11s %-7s %6s %8s %8s",
		"IFACE", "STATE", "SPEED", "DUPLEX", "MTU", "RX ERR", "TX ERR")))
	for _, l := range r.Links {
		state := dGreen.Render("up")
		switch {
		case !l.AdminUp:
			state = dDim.Render("admin-down")
		case !l.Carrier:
			state = dRed.Render("no link")
		}
		speed := dDim.Render("—")
		if l.SpeedKnown && l.Speed > 0 {
			speed = fmt.Sprintf("%d Mb/s", l.Speed)
		} else if l.Wireless {
			speed = dDim.Render("wireless")
		}
		duplex := dDim.Render("—")
		if l.DuplexKnown {
			duplex = l.Duplex
			if l.Duplex == "half" {
				duplex = dYellow.Render("half")
			}
		}
		rxe := fmt.Sprintf("%d", l.Stats.RxErrors)
		txe := fmt.Sprintf("%d", l.Stats.TxErrors)
		if l.Stats.RxErrors > 0 {
			rxe = dYellow.Render(rxe)
		}
		if l.Stats.TxErrors > 0 {
			txe = dYellow.Render(txe)
		}
		fmt.Printf("%s %s %s %s %6d %s %s\n",
			padRight(l.Name, 12), padRight(state, 10), padRight(speed, 11),
			padRight(duplex, 7), l.MTU, padLeft(rxe, 8), padLeft(txe, 8))
	}

	if len(r.Findings) == 0 {
		fmt.Printf("\n%s %s\n", dGreen.Render("✓"),
			"no physical-layer faults on any interface"+skippedSuffix(r))
		return
	}

	fmt.Println()
	for i, f := range r.Findings {
		mark, style := dGreen.Render("✓"), dGreen
		switch f.Severity {
		case nic.Critical:
			mark, style = dRed.Render("✗"), dRed
		case nic.Warning:
			mark, style = dYellow.Render("⚠"), dYellow
		default:
			mark, style = dDim.Render("·"), dDim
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

	if len(r.Skipped) > 0 {
		fmt.Println()
		for _, s := range r.Skipped {
			fmt.Printf("%s %s\n", dDim.Render("·"), dDim.Render(s))
		}
	}
}

// padLeft is padRight's right-aligned twin, for numeric columns. Same reason
// for measuring with ansi.StringWidth: the counts are coloured when non-zero.
func padLeft(s string, w int) string {
	if n := w - ansi.StringWidth(s); n > 0 {
		return strings.Repeat(" ", n) + s
	}
	return s
}

func skippedSuffix(r *nic.Report) string {
	if len(r.Skipped) == 0 {
		return ""
	}
	return " (" + r.Skipped[0] + ")"
}
