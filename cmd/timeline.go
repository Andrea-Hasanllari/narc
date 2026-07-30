package cmd

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"narc/internal/snapshot"
)

// Log implements `narc log <CIDR>`: the stored sweeps for one network, newest
// first, each summarised by what changed since the sweep before it.
//
// narc has been keeping this history since the first release and only ever read
// the most recent entry. "What changed since I was last here?" was a badge in a
// header; this makes it a question you can ask about any point in time.
func Log(args []string) error {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	var (
		jsonOut = fs.Bool("json", false, "print JSON instead of the timeline")
		limit   = fs.Int("limit", 20, "show at most this many sweeps")
		full    = fs.Bool("full", false, "list every changed host, not just the counts")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: narc log <CIDR> [flags]

The stored sweeps for one network, newest first, each showing what changed since
the sweep before it. Use `+"`narc diff`"+` to see any two in detail.

examples:
  narc log 192.168.1.0/24
  narc log 192.168.1.0/24 --full
  narc log 192.168.1.0/24 --json | jq '.[0].changed'

flags:
`)
		fs.PrintDefaults()
	}
	cidr, err := oneArg(fs, args, "a CIDR, e.g. `narc log 192.168.1.0/24`")
	if err != nil {
		return err
	}

	hist, err := snapshot.History(cidr)
	if err != nil {
		return err
	}
	if len(hist) == 0 {
		return fmt.Errorf("no snapshots stored for %s — run `narc subnet %s` first", cidr, cidr)
	}
	if *limit > 0 && len(hist) > *limit {
		hist = hist[:*limit]
	}

	type entry struct {
		Time    time.Time        `json:"time"`
		Hosts   int              `json:"hosts"`
		New     int              `json:"new"`
		Gone    int              `json:"gone"`
		Changed int              `json:"changed"`
		First   bool             `json:"first,omitempty"` // nothing older to compare against
		Deltas  []snapshot.Delta `json:"deltas,omitempty"`
		Err     string           `json:"err,omitempty"`
	}

	out := make([]entry, 0, len(hist))
	for i, e := range hist {
		row := entry{Time: e.Time, Hosts: e.Hosts}
		cur, err := snapshot.Load(e.Path)
		if err != nil {
			row.Err = err.Error()
			out = append(out, row)
			continue
		}
		// Compare against the next-older stored sweep. The oldest one has nothing
		// behind it, which is stated rather than shown as "no changes" — those
		// are very different facts.
		if i+1 >= len(hist) {
			row.First = true
			out = append(out, row)
			continue
		}
		prev, err := snapshot.Load(hist[i+1].Path)
		if err != nil {
			row.Err = err.Error()
			out = append(out, row)
			continue
		}
		deltas := snapshot.Compare(prev, cur)
		row.New, row.Gone, row.Changed = snapshot.Counts(deltas)
		row.Deltas = deltas
		out = append(out, row)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("%s %s %s   %s\n", dTitle.Render("narc"), dDim.Render("· log ·"), dCyan.Render(cidr),
		dDim.Render(count(len(hist), "sweep")+" stored"))
	fmt.Println()
	for _, row := range out {
		when := row.Time.Format("2006-01-02 15:04:05")
		age := dDim.Render(fmt.Sprintf("(%s ago)", age(time.Since(row.Time))))
		switch {
		case row.Err != "":
			fmt.Printf("%s %s  %s\n", when, age, dYellow.Render("unreadable: "+row.Err))
			continue
		case row.First:
			fmt.Printf("%s %s  %s  %s\n", when, age, dDim.Render(count(row.Hosts, "host")),
				dDim.Render("· oldest stored sweep, nothing to compare against"))
			continue
		}
		fmt.Printf("%s %s  %s  %s\n", when, age,
			dDim.Render(count(row.Hosts, "host")), changeBadge(row.New, row.Gone, row.Changed))
		if *full {
			for _, d := range row.Deltas {
				printDelta(d, "      ")
			}
		}
	}
	return nil
}

// Diff implements `narc diff <CIDR> [<a> [<b>]]`: the full difference between
// two stored sweeps.
func Diff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "print JSON instead of the diff")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: narc diff <CIDR> [<from> [<to>]]

The difference between two stored sweeps of one network. Defaults to the two
most recent, which is the common case.

A sweep is named by any of:
  latest | now         the most recent sweep
  prev | previous      the one before that
  <n>                  n sweeps back (0 is the newest)
  <duration>           the newest sweep at least this old, e.g. 24h, 7d is 168h
  <timestamp prefix>   2026-07-30, 2026-07-30T10, 20260730T101500

Run `+"`narc log <CIDR>`"+` to see what is stored.

examples:
  narc diff 192.168.1.0/24
  narc diff 192.168.1.0/24 24h latest
  narc diff 192.168.1.0/24 2026-07-29 2026-07-30
  narc diff 192.168.1.0/24 --json | jq '.deltas[] | select(.change=="NEW")'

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
		return fmt.Errorf("need a CIDR, e.g. `narc diff 192.168.1.0/24`")
	}
	if len(positional) > 3 {
		return fmt.Errorf("at most a CIDR and two sweeps (got %s)", strings.Join(positional, " "))
	}
	cidr := positional[0]
	fromSel, toSel := "prev", "latest"
	if len(positional) >= 2 {
		fromSel = positional[1]
	}
	if len(positional) >= 3 {
		toSel = positional[2]
	}

	fromE, err := snapshot.Resolve(cidr, fromSel)
	if err != nil {
		return err
	}
	toE, err := snapshot.Resolve(cidr, toSel)
	if err != nil {
		return err
	}
	from, err := snapshot.Load(fromE.Path)
	if err != nil {
		return err
	}
	to, err := snapshot.Load(toE.Path)
	if err != nil {
		return err
	}

	// Comparing a sweep with itself is almost always a mistake in the selectors,
	// and silently printing "no changes" would hide it.
	if fromE.Path == toE.Path {
		return fmt.Errorf("%q and %q both name the sweep from %s — pick two different points (`narc log %s`)",
			fromSel, toSel, fromE.Time.Format("2006-01-02 15:04:05"), cidr)
	}
	// Comparing forwards is what everyone means; quietly swapping would make the
	// NEW/GONE labels lie, so order them and say so.
	swapped := from.Time.After(to.Time)
	if swapped {
		from, to = to, from
		fromE, toE = toE, fromE
	}

	deltas := snapshot.Compare(from, to)
	added, gone, changed := snapshot.Counts(deltas)

	if *jsonOut {
		// Always an array, never null: `jq '.deltas[]'` must work on a run where
		// nothing changed, which is the common case and the one a script hits at
		// 3am. A field that changes JSON *type* with the result is a trap.
		if deltas == nil {
			deltas = []snapshot.Delta{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			CIDR    string           `json:"cidr"`
			From    time.Time        `json:"from"`
			To      time.Time        `json:"to"`
			New     int              `json:"new"`
			Gone    int              `json:"gone"`
			Changed int              `json:"changed"`
			Deltas  []snapshot.Delta `json:"deltas"`
		}{cidr, from.Time, to.Time, added, gone, changed, deltas})
	}

	fmt.Printf("%s %s %s\n", dTitle.Render("narc"), dDim.Render("· diff ·"), dCyan.Render(cidr))
	fmt.Printf("%s\n", dDim.Render(fmt.Sprintf("  %s  →  %s   (%s apart)",
		from.Time.Format("2006-01-02 15:04:05"), to.Time.Format("2006-01-02 15:04:05"),
		age(to.Time.Sub(from.Time)))))
	if swapped {
		fmt.Printf("%s\n", dDim.Render("  (ordered oldest → newest so NEW and GONE mean what they say)"))
	}
	fmt.Println()

	if len(deltas) == 0 {
		fmt.Println(dGreen.Render("✓ nothing changed"))
		return nil
	}
	fmt.Println(changeBadge(added, gone, changed))
	fmt.Println()

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, d := range deltas {
		fmt.Fprintf(tw, "%s\t%s\n", changeMark(d.Change), d.IP)
	}
	tw.Flush()

	// Details only for hosts that changed — NEW and GONE say everything already.
	for _, d := range deltas {
		if d.Change != snapshot.Changed {
			continue
		}
		fmt.Printf("\n%s %s\n", dYellow.Render("~"), dCyan.Render(d.IP))
		for _, line := range d.Lines {
			fmt.Printf("    %s\n", dDim.Render(line))
		}
	}
	return nil
}

// printDelta renders one host's change inline, for `narc log --full`.
func printDelta(d snapshot.Delta, indent string) {
	fmt.Printf("%s%s %s", indent, changeMark(d.Change), d.IP)
	if len(d.Lines) > 0 {
		fmt.Printf("  %s", dDim.Render(strings.Join(d.Lines, "; ")))
	}
	fmt.Println()
}

func changeMark(c snapshot.Change) string {
	switch c {
	case snapshot.New:
		return dGreen.Render("+ NEW    ")
	case snapshot.Gone:
		return dRed.Render("- GONE   ")
	default:
		return dYellow.Render("~ CHANGED")
	}
}

func changeBadge(added, gone, changed int) string {
	var parts []string
	if added > 0 {
		parts = append(parts, dGreen.Render(fmt.Sprintf("+%d new", added)))
	}
	if gone > 0 {
		parts = append(parts, dRed.Render(fmt.Sprintf("-%d gone", gone)))
	}
	if changed > 0 {
		parts = append(parts, dYellow.Render(fmt.Sprintf("~%d changed", changed)))
	}
	if len(parts) == 0 {
		return dDim.Render("no change")
	}
	return strings.Join(parts, dDim.Render("  ·  "))
}

// oneArg parses flags that may appear either side of a single positional.
func oneArg(fs *flag.FlagSet, args []string, want string) (string, error) {
	var positional []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			return "", err
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(positional) != 1 {
		fs.Usage()
		return "", fmt.Errorf("need %s", want)
	}
	return positional[0], nil
}
