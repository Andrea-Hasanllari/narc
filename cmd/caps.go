package cmd

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"text/tabwriter"

	"github.com/Andrea-Hasanllari/narc/internal/platform"
)

// Caps implements `narc caps`: what this build can and can't do on this host,
// and what each gap costs you. Run it first when a column looks empty.
func Caps(args []string) error {
	fs := flag.NewFlagSet("caps", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "print JSON instead of a table")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: narc caps [--json]\n\n"+
			"Reports every OS- or dependency-gated facility narc uses and whether\n"+
			"this host provides it. Linux is the supported target.\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	caps := platform.Capabilities()

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"os":           runtime.GOOS,
			"arch":         runtime.GOARCH,
			"supported_os": platform.Supported(),
			"capabilities": caps,
		})
	}

	fmt.Printf("narc on %s/%s\n", runtime.GOOS, runtime.GOARCH)
	if !platform.Supported() {
		fmt.Printf("\n⚠ %s is not a supported target — Linux is. Degraded facilities below.\n", runtime.GOOS)
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "\nCAPABILITY\tSTATUS\tDETAIL")
	for _, c := range caps {
		status := "✓ ok"
		if !c.Available {
			status = "✗ unavailable"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", c.Name, status, c.Detail)
	}
	tw.Flush()

	missing := platform.Missing()
	if len(missing) == 0 {
		fmt.Println("\n✓ everything narc needs is available")
		return nil
	}
	fmt.Println("\nwhat you lose:")
	for _, c := range missing {
		fmt.Printf("  %s → %s\n", c.Name, c.Impact)
	}
	return nil
}
