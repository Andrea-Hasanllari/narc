package cmd

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/tui"
	tea "github.com/charmbracelet/bubbletea"
)

// App is bare `narc` on a terminal, and `narc ui` anywhere a terminal is: the
// tabs over doctor, the subnet sweep, the socket table and the database, with `why` one key
// away from any row.
func App(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	every := fs.Duration("every", 30*time.Second, "how often the Doctor tab re-checks")
	fs.Usage = func() {
		fmt.Fprint(helpOut, `usage: narc [ui] [--every 30s]

The live console. Opens on Doctor, which re-runs every --every and logs
each finding the moment it appears or clears — leave it open to catch an
intermittent fault.

  1 Doctor   2 Hosts (sweeps the local subnet when first opened)   3 Conns   4 Path
  5 DB — locks, idle transactions and long queries in the database $NARC_DSN names
  y          why — walk every layer to the host or connection under the cursor
  h          hops — the live path to it, with per-hop loss and the MTU verdict
  tab        next tab        q  quit

flags:
`)
		printFlags(fs)
	}
	if err := parseNoArgs(fs, args, "to walk to a host: narc why <host>"); err != nil {
		return err
	}
	if !stdoutIsTTY() {
		return needTTY("narc ui", "run `narc doctor` for a one-shot report, or `narc help` for the commands")
	}
	if *every < 5*time.Second {
		return usagef("--every %s is too often: doctor takes about a second and sends probes; 5s is the floor", *every)
	}

	c, err := conns.Local(conns.DefaultOptions())
	if err != nil {
		return err
	}
	defer c.Close()

	dopts := doctor.DefaultOptions()
	dopts.DSN = os.Getenv("NARC_DSN")
	sopts := scan.DefaultOptions()
	sopts.Privileged = os.Geteuid() == 0

	_, err = tea.NewProgram(tui.NewApp(dopts, *every, c, sopts), tea.WithAltScreen()).Run()
	return err
}
