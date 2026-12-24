package cmd

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/otprobe"
	"github.com/Andrea-Hasanllari/narc/internal/why"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// OTProbe implements `narc ot <host>`: ask industrial devices to identify
// themselves.
//
// This is the only narc command that sends a protocol payload to plant
// equipment, and it is a separate command rather than a flag on `subnet` for
// exactly that reason: it should be something an operator chooses, types, and
// can be asked about — not a flag they inherited from a copied command line.
func OTProbe(args []string) error {
	fs := flag.NewFlagSet("ot", flag.ContinueOnError)
	var (
		jsonOut = fs.Bool("json", false, "machine-readable")
		portCsv = fs.String("ports", "", "ports to speak to (default: every industrial protocol narc knows)")
		timeout = fs.Duration("timeout", 2*time.Second, "per-device budget")
		pace    = fs.Duration("pace", 200*time.Millisecond, "minimum gap between devices")
		yes     = fs.Bool("yes", false, "confirm you have authorisation to probe this equipment")
	)
	fs.Usage = func() {
		fmt.Fprint(helpOut, `usage: narc ot <host[,host...]> --yes

Asks industrial devices to identify themselves, and reports what they said.

"Port 502 is open" tells you nothing you didn't know. "The PLC answers Modbus
and returns exception 0x0B — gateway target device failed to respond" tells you
the fault is behind the gateway, not in your network. No general-purpose tool
says that.

Protocols: Modbus/TCP (502), EtherNet/IP (44818), OPC UA (4840).

⚠  THIS SENDS DATA TO PLANT EQUIPMENT. Everything narc sends is a read-only
   identification request defined by its own protocol as having no side effects,
   narc opens one connection, sends one request, reads one reply and closes, and
   it never writes a coil, register, tag or variable. But some PLCs and field
   devices have small connection tables or firmware that faults on unexpected
   input, and a diagnostic tool that stops a production line has done more
   damage than the fault it was chasing.

   So this command requires --yes, is never reached by `+"`narc doctor`"+`, and paces
   itself between devices. If you do not know that the equipment tolerates it,
   ask the controls engineer before you run it, not after.

exit status: 0 every device answered · 1 something didn't · 69 nothing was probed

examples:
  narc ot 10.4.0.10 --yes
  narc ot 10.4.0.10,10.4.0.11 --ports 502 --yes
  narc ot 10.4.0.10 --yes --json | jq '.[] | select(.fault != null)'

flags:
`)
		printFlags(fs)
	}
	// Flags may come before or after the host, the way they can everywhere else
	// in narc. Without this, `narc ot 10.4.0.10 --yes` parses as "no flags at
	// all" and the refusal fires on a command line that did consent.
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
		return usagef("need at least one host")
	}
	if !*yes {
		fs.Usage()
		return usagef("refusing to send anything to industrial equipment without --yes")
	}

	ports, err := otPorts(*portCsv)
	if err != nil {
		return err
	}

	var hosts []string
	for _, h := range strings.Split(strings.Join(positional, ","), ",") {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		// Accept the same target grammar as the rest of narc, then drop the
		// port: this command decides its own ports by protocol.
		t, err := why.ParseTarget(h)
		if err != nil {
			return UsageError{err}
		}
		hosts = append(hosts, t.Host)
	}
	if len(hosts) == 0 {
		return usagef("no hosts given")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	o := otprobe.DefaultOptions()
	o.Timeout, o.Pace = *timeout, *pace

	var results []*otprobe.Result
	first := true
	for _, h := range hosts {
		for _, p := range ports {
			if err := ctx.Err(); err != nil {
				break
			}
			// Pace between every exchange, not just between hosts: a cell often
			// sits behind one gateway, and a burst arrives there either way.
			if !first && o.Pace > 0 {
				select {
				case <-ctx.Done():
				case <-time.After(o.Pace):
				}
			}
			first = false

			res, err := otprobe.Probe(ctx, h, p, o)
			if err != nil {
				return err
			}
			results = append(results, res)
		}
	}

	if *jsonOut {
		if err := otJSON.write(results); err != nil {
			return err
		}
	} else {
		printOT(results)
	}

	if len(results) == 0 {
		return ExitError{Code: ExitFailed}
	}
	for _, r := range results {
		if !r.Spoke || r.Fault != "" {
			return ExitError{Code: 1}
		}
	}
	return nil
}

// otPorts resolves the port list, defaulting to every protocol narc can speak.
// A port narc has no prober for is refused rather than silently skipped: asking
// narc to probe port 80 and getting silence would look like a dead device.
func otPorts(csv string) ([]int, error) {
	if strings.TrimSpace(csv) == "" {
		ports := otprobe.SupportedPorts()
		sort.Ints(ports)
		return ports, nil
	}
	var out []int
	for _, tok := range strings.Split(csv, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		n, err := strconv.Atoi(tok)
		if err != nil {
			return nil, usagef("invalid port %q", tok)
		}
		if _, ok := otprobe.Supported(n); !ok {
			return nil, usagef("narc has no read-only probe for port %d — it speaks %v", n, otprobe.SupportedPorts())
		}
		out = append(out, n)
	}
	return out, nil
}

func printOT(results []*otprobe.Result) {
	fmt.Printf("%s %s   %s\n", dTitle.Render("narc"), dDim.Render("· ot"),
		dDim.Render(words.Count(len(results), "exchange")+", read-only"))
	fmt.Println()

	for _, r := range results {
		who := net.JoinHostPort(r.IP, strconv.Itoa(r.Port))
		switch {
		case r.Fault != "":
			// The most valuable line this command prints: the device is alive
			// and speaking, and telling you where the fault is.
			fmt.Printf("%s %s %s\n", dYellow.Render("⚠"),
				padRight(who, 22), dDim.Render(r.Protocol))
			fmt.Printf("    %s\n", dYellow.Render(r.Fault))
		case r.Spoke:
			fmt.Printf("%s %s %s\n", dGreen.Render("✓"),
				padRight(who, 22), dDim.Render(r.Protocol))
			if r.Identity != "" {
				fmt.Printf("    %s\n", r.Identity)
			}
		default:
			fmt.Printf("%s %s %s\n", dDim.Render("·"),
				padRight(who, 22), dDim.Render(r.Protocol))
			fmt.Printf("    %s\n", dDim.Render(r.Detail))
		}
	}

	fmt.Printf("\n%s\n", dDim.Render(
		"narc sent one read-only identification request to each device that accepted a connection, and closed it. "+
			"It never writes to a device."))
}
