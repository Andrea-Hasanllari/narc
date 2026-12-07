package cmd

import (
	"flag"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/snapshot"
)

// Snapshots implements `narc snapshots`: see, bound, and delete what narc has
// written to disk.
//
// This exists because of ⑪. `narc subnet` wrote a new timestamped file on every
// sweep with no retention and no way to list or remove them, and those files
// hold the hostnames and MAC addresses of whatever network narc was pointed at.
// For a tool that gets carried between customer sites, a documented lifecycle
// and a one-command purge are not a nicety.
func Snapshots(args []string) error {
	sub := ""
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "", "ls", "list":
		return snapshotsList(args)
	case "prune":
		return snapshotsPrune(args)
	case "purge":
		return snapshotsPurge(args)
	case "path":
		fmt.Println(snapshot.Dir())
		return nil
	default:
		snapshotsUsage()
		return usagef("unknown subcommand %q", sub)
	}
}

func snapshotsUsage() {
	fmt.Fprintf(helpOut, `usage: narc snapshots [ls|prune|purge|path] [flags]

narc stores one sweep per file under the directory `+"`narc snapshots path`"+` prints,
so it can tell you what changed since you were last on a network. Those files
contain hostnames and MAC addresses of the network that was swept.

  ls     [--json]       what is stored, how old, and how much space it uses
  prune  [--keep N] [--older-than DUR] [--cidr C] [--dry-run]
                        enforce retention (a sweep already keeps the newest %d)
  purge  [--cidr C] --yes
                        delete everything, including the "latest" pointers
  path                  print the storage directory

`, snapshot.DefaultKeep)
}

func snapshotsList(args []string) error {
	fs := flag.NewFlagSet("snapshots ls", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "print JSON instead of the table")
	fs.Usage = func() { snapshotsUsage(); subFlags(fs) }
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	entries, err := snapshot.List()
	if err != nil {
		return err
	}
	if *jsonOut {
		// The one list command without --json (CLI-01): a script that wants
		// to know what narc is keeping, and how much, had to parse a table.
		var total int64
		for _, e := range entries {
			total += e.Size
		}
		return writeJSON("snapshots", struct {
			Dir       string           `json:"dir"`
			Snapshots []snapshot.Entry `json:"snapshots"`
			Bytes     int64            `json:"total_bytes"`
		}{snapshot.Dir(), entries, total})
	}
	fmt.Printf("%s %s   %s\n", dTitle.Render("narc"), dDim.Render("· snapshots"), dDim.Render(snapshot.Dir()))
	if len(entries) == 0 {
		fmt.Println("\nno snapshots stored")
		return nil
	}

	var total int64
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "\nCIDR\tWHEN\tAGE\tHOSTS\tSIZE")
	for _, e := range entries {
		total += e.Size
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n",
			dash(e.CIDR), e.Time.Format("2006-01-02 15:04:05"),
			age(time.Since(e.Time)), e.Hosts, bytesH(e.Size))
	}
	tw.Flush()
	fmt.Printf("\n%s, %s\n", count(len(entries), "snapshot"), bytesH(total))
	return nil
}

func snapshotsPrune(args []string) error {
	fs := flag.NewFlagSet("snapshots prune", flag.ContinueOnError)
	var (
		keep      = fs.Int("keep", snapshot.DefaultKeep, "keep this many of the newest snapshots per CIDR")
		olderThan = fs.Duration("older-than", 0, "also delete anything older than this, e.g. 720h (0 = off)")
		cidr      = fs.String("cidr", "", "limit to one CIDR, exactly as it was swept (default: all)")
		dryRun    = fs.Bool("dry-run", false, "print what would be deleted and delete nothing")
	)
	fs.Usage = func() { snapshotsUsage(); subFlags(fs) }
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *keep < 0 {
		return usagef("--keep cannot be negative (use `narc snapshots purge` to delete everything)")
	}

	if *dryRun {
		doomed, err := snapshot.WouldPrune(*cidr, *keep, *olderThan)
		if err != nil {
			return err
		}
		if len(doomed) == 0 {
			fmt.Println("nothing to prune")
			return nil
		}
		var freed int64
		for _, e := range doomed {
			freed += e.Size
			fmt.Printf("would delete  %s  (%s, %s old)\n",
				e.Path, bytesH(e.Size), age(time.Since(e.Time)))
		}
		fmt.Printf("\n%s, %s — re-run without --dry-run\n", count(len(doomed), "snapshot"), bytesH(freed))
		return nil
	}

	removed, freed, err := snapshot.Prune(*cidr, *keep, *olderThan)
	if err != nil {
		return err
	}
	if removed == 0 {
		fmt.Println("nothing to prune")
		return nil
	}
	fmt.Printf("deleted %s, freed %s\n", count(removed, "snapshot"), bytesH(freed))
	return nil
}

func snapshotsPurge(args []string) error {
	fs := flag.NewFlagSet("snapshots purge", flag.ContinueOnError)
	var (
		cidr = fs.String("cidr", "", "limit to one CIDR, exactly as it was swept (default: all)")
		yes  = fs.Bool("yes", false, "required: confirm the deletion")
	)
	fs.Usage = func() { snapshotsUsage(); subFlags(fs) }
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	// Purge is unrecoverable and takes the "latest" pointers with it, so the
	// next sweep of these networks will report every host as NEW. That is worth
	// one explicit flag.
	if !*yes {
		scope := "every network narc has swept"
		if *cidr != "" {
			scope = *cidr
		}
		return usagef("purge deletes all stored snapshots for %s and cannot be undone; re-run with --yes", scope)
	}

	removed, freed, err := snapshot.Purge(*cidr)
	if err != nil {
		return err
	}
	fmt.Printf("deleted %s, freed %s\n", count(removed, "file"), bytesH(freed))
	return nil
}

// count renders "1 snapshot" / "4 snapshots" — "1 snapshots" reads like a bug
// in the tool, which is not the impression a diagnostic wants to give. It
// borrows doctor.go's plural suffix so there is one rule for both.
func count(n int, noun string) string {
	return fmt.Sprintf("%d %s%s", n, noun, plural(n))
}

// age renders a duration the way you read it off a listing: coarse, and never
// more precision than the number deserves.
func age(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}
