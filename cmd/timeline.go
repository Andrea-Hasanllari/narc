package cmd

import (
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/baseline"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/snapshot"
	"github.com/Andrea-Hasanllari/narc/internal/words"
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
		fmt.Fprintf(helpOut, `usage: narc log [CIDR] [flags]

The stored sweeps for one network, newest first, each showing what changed since
the sweep before it. Use `+"`narc diff`"+` to see any two in detail. Without a
CIDR, the network this host is on.

examples:
  narc log
  narc log 192.168.1.0/24
  narc log 192.168.1.0/24 --full
  narc log 192.168.1.0/24 --json | jq '.[0].changed'

flags:
`)
		printFlags(fs)
	}
	positional, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(positional) > 1 {
		return usagef("one network at a time (got %s)", strings.Join(positional, " "))
	}
	if len(positional) == 0 {
		if positional, err = withLocalCIDR(positional); err != nil {
			return err
		}
	}
	cidr := positional[0]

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
		Deltas  []snapshot.Delta `json:"deltas"`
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
		return writeJSON("log", out)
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
		fmt.Fprintf(helpOut, `usage: narc diff [CIDR] [<from> [<to>]]

The difference between two stored sweeps of one network. Defaults to the two
most recent, which is the common case, of the network this host is on.

A sweep is named by any of:
  latest | now         the most recent sweep
  prev | previous      the one before that
  <n>                  n sweeps back (0 is the newest)
  <duration>           the newest sweep at least this old, e.g. 24h, 7d is 168h
  <timestamp prefix>   2026-07-30, 2026-07-30T10, 20260730T101500

Run `+"`narc log <CIDR>`"+` to see what is stored.

examples:
  narc diff
  narc diff 24h latest
  narc diff 192.168.1.0/24 24h latest
  narc diff 192.168.1.0/24 2026-07-29 2026-07-30
  narc diff 192.168.1.0/24 --json | jq '.deltas[] | select(.change=="NEW")'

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
	if len(positional) == 0 || !looksLikeNetwork(positional[0]) {
		var err error
		if positional, err = withLocalCIDR(positional); err != nil {
			return err
		}
	}
	if len(positional) > 3 {
		return usagef("at most a CIDR and two sweeps (got %s)", strings.Join(positional, " "))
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
		return writeJSON("diff", struct {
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

// looksLikeNetwork tells a CIDR or an address from a sweep selector (latest,
// prev, 3, 24h, 2026-07-30): none of those has a slash or parses as an IP.
func looksLikeNetwork(s string) bool {
	return strings.Contains(s, "/") || net.ParseIP(s) != nil
}

// withLocalCIDR puts the network this host is on in front of positional.
// `log` and `diff` only read what is stored, so defaulting costs nothing and
// sends nothing; "need a CIDR" when narc knows the answer was a dead end.
func withLocalCIDR(positional []string) ([]string, error) {
	cidr := doctor.Locate().Subnet
	if cidr == "" {
		return nil, usagef("need a CIDR: narc could not tell which network this host is on")
	}
	return append([]string{cidr}, positional...), nil
}

// Timeline implements `narc timeline`: every dated thing narc has recorded,
// merged onto one axis.
//
// `narc log` answers "what happened on this network?" and needs a CIDR. This
// answers the question you actually have during an incident — "what happened at
// all, and in what order?" — across every network swept and every baseline
// taken. Three separate views of the same three facts is homework; one axis is
// a diagnosis.
//
// What it can and cannot merge is worth stating plainly. narc stores sweep
// snapshots and baselines, both timestamped, so those are on the axis. It does
// **not** store interface counters or socket state over time, because that
// needs a daemon and narc deliberately isn't one — so a link flap cannot appear
// here unless a sweep or baseline happened to straddle it. `narc drift` is the
// way to see that, and this command points at it.
func Timeline(args []string) error {
	fs := flag.NewFlagSet("timeline", flag.ContinueOnError)
	var (
		jsonOut = fs.Bool("json", false, "machine-readable")
		limit   = fs.Int("limit", 30, "show at most this many events")
	)
	fs.Usage = func() {
		fmt.Fprint(helpOut, `usage: narc timeline [flags]

Every dated thing narc has recorded, newest first, on one axis: sweeps of every
network and every baseline taken.

`+"`narc log <CIDR>`"+` answers "what happened on this network". This answers "what
happened at all, and in what order" — which is the question you have when
something broke and you don't yet know where.

narc does not record interface counters or socket state over time; that needs a
daemon and narc is deliberately not one. Those show up here only when a sweep or
a baseline straddled the change. Use `+"`narc drift`"+` for the rest.

exit status: 0 always (this is a report, not a verdict)

flags:
`)
		printFlags(fs)
	}
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	events, err := collectEvents()
	if err != nil {
		return err
	}
	sort.Slice(events, func(i, j int) bool { return events[i].At.After(events[j].At) })
	if *limit > 0 && len(events) > *limit {
		events = events[:*limit]
	}

	if *jsonOut {
		return writeJSON("timeline", events)
	}
	printTimeline(events)
	return nil
}

// Event is one dated thing narc knows about.
type Event struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`    // sweep | baseline
	Subject string    `json:"subject"` // CIDR or baseline name
	Summary string    `json:"summary"`
	Hosts   int       `json:"hosts,omitempty"` // a sweep's host count
	// Changes is what a sweep found different from the sweep of the same
	// network before it; nil for a baseline and for the oldest sweep stored.
	Changes *SweepChanges `json:"changes,omitempty"`
}

// SweepChanges counts one sweep's differences from the one before it.
type SweepChanges struct {
	New     int `json:"new"`
	Gone    int `json:"gone"`
	Changed int `json:"changed"`
}

func (c *SweepChanges) none() bool { return c != nil && c.New+c.Gone+c.Changed == 0 }

// sweepSummary is a sweep's line: its size, and what changed since the
// sweep of the same network before it. "6 hosts" on every row said nothing:
// phones sleeping and waking made the counts swing, and the timeline could
// not show which sweep a device actually appeared in (SCAN-04).
func sweepSummary(hosts int, c *SweepChanges) string {
	s := words.Count(hosts, "host")
	switch {
	case c == nil:
		return s + " · first sweep stored, nothing to compare against"
	case c.none():
		return s + " · no change"
	}
	var parts []string
	if c.New > 0 {
		parts = append(parts, fmt.Sprintf("+%d new", c.New))
	}
	if c.Gone > 0 {
		parts = append(parts, fmt.Sprintf("-%d gone", c.Gone))
	}
	if c.Changed > 0 {
		parts = append(parts, fmt.Sprintf("~%d changed", c.Changed))
	}
	return s + " · " + strings.Join(parts, " ")
}

// sweepChanges compares each stored sweep with the next-older one of the same
// network. entries is snapshot.List's order, newest first.
func sweepChanges(entries []snapshot.Entry) map[string]*SweepChanges {
	out := map[string]*SweepChanges{}
	newer := map[string]*snapshot.Snapshot{} // CIDR → the last (newer) sweep loaded
	newerPath := map[string]string{}
	for _, e := range entries {
		cur, err := snapshot.Load(e.Path)
		if err != nil {
			continue
		}
		if n, ok := newer[e.CIDR]; ok {
			a, g, c := snapshot.Counts(snapshot.Compare(cur, n))
			out[newerPath[e.CIDR]] = &SweepChanges{New: a, Gone: g, Changed: c}
		}
		newer[e.CIDR], newerPath[e.CIDR] = cur, e.Path
	}
	return out
}

func collectEvents() ([]Event, error) {
	var out []Event

	entries, err := snapshot.List()
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Time.After(entries[j].Time) })
	changes := sweepChanges(entries)
	for _, e := range entries {
		c := changes[e.Path]
		out = append(out, Event{
			At: e.Time, Kind: "sweep", Subject: e.CIDR,
			Summary: sweepSummary(e.Hosts, c), Hosts: e.Hosts, Changes: c,
		})
	}

	bs, err := baseline.List()
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, b := range bs {
		s := words.Count(b.Links, "interface") + ", " + words.Count(b.Ports, "listener")
		if b.Sweep != "" {
			s += ", inventory of " + b.Sweep
		}
		if b.Note != "" {
			s += " — " + b.Note
		}
		out = append(out, Event{At: b.Captured, Kind: "baseline", Subject: b.Name, Summary: s})
	}
	return out, nil
}

func printTimeline(events []Event) {
	fmt.Printf("%s %s   %s\n", dTitle.Render("narc"), dDim.Render("· timeline"),
		dDim.Render(words.Count(len(events), "event")))

	if len(events) == 0 {
		fmt.Printf("\n%s\n", "nothing recorded yet")
		fmt.Printf("%s\n", dRemedy.Render(
			"→ narc subnet <CIDR> records a sweep; narc baseline save records a posture"))
		return
	}

	fmt.Println()
	var lastDay string
	for i := 0; i < len(events); i++ {
		e := events[i]
		day := e.At.Format("2006-01-02")
		if day != lastDay {
			fmt.Printf("%s\n", dCyan.Render(day))
			lastDay = day
		}
		// A run of sweeps of one network that found nothing new is one line,
		// not a screen of identical rows. The newest of the run is shown in
		// full; the rest collapse under it.
		if e.Kind == "sweep" && e.Changes.none() {
			j := i + 1
			for j < len(events) && events[j].Kind == "sweep" && events[j].Subject == e.Subject &&
				events[j].Changes.none() && events[j].At.Format("2006-01-02") == day {
				j++
			}
			if j-i > 1 {
				fmt.Printf("  %s %s %s %s\n",
					dDim.Render(events[j-1].At.Format("15:04")+"–"+e.At.Format("15:04")), dDim.Render("·"),
					padRight(e.Kind, 9), e.Subject)
				fmt.Printf("      %s\n", dDim.Render(fmt.Sprintf("%d sweeps, no change · %s",
					j-i, words.Count(e.Hosts, "host"))))
				i = j - 1
				continue
			}
		}
		mark := dDim.Render("·")
		if e.Kind == "baseline" {
			mark = dGreen.Render("★") // a deliberate reference point, not routine
		}
		fmt.Printf("  %s %s %s %s\n",
			dDim.Render(e.At.Format("15:04")), mark,
			padRight(e.Kind, 9), e.Subject)
		fmt.Printf("      %s\n", dDim.Render(e.Summary))
	}

	fmt.Printf("\n%s\n", dDim.Render(
		"interface counters and socket state are not recorded over time — narc is not a daemon. "+
			"Use `narc drift` to compare now against a baseline."))
}
