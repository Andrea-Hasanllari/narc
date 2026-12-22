package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// F66, F67: 1 and 2 are verdicts, 64 is a wrong command line and 69 is narc
// failing at the job. Run through the real binary, because the mapping is
// spread between main and every command, and that is where it went wrong.
func TestExitStatuses(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := filepath.Join(t.TempDir(), "narc")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	for _, tc := range []struct {
		want int
		args []string
	}{
		{0, []string{"version"}},
		{0, []string{"snapshots", "--json"}},
		{64, []string{"doctor", "--quite"}},
		{64, []string{"docter"}},
		{64, []string{"ui"}}, // a panel with no terminal to draw on
		{64, []string{"db"}},
		{64, []string{"db", "pg"}},            // no connection string anywhere
		{64, []string{"db", "pg", "--watch"}}, // likewise
		{69, []string{"db", "pg", "--dsn-file", "/nonexistent/dsn"}},
		{2, []string{"db", "pg", "postgres://u:p@127.0.0.1:1/x?sslmode=disable"}}, // refused: a verdict
		{69, []string{"drift"}},
		{69, []string{"compare", "a", "b"}},
		{69, []string{"log", "192.0.2.0/24"}},
		{69, []string{"diff", "192.0.2.0/24"}},
	} {
		c := exec.Command(bin, tc.args...)
		c.Env = append(os.Environ(), "XDG_DATA_HOME="+t.TempDir(), "NARC_DSN=")
		out, err := c.CombinedOutput()
		got := 0
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			got = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("narc %v: exit %d, want %d\n%s", tc.args, got, tc.want, out)
		}
	}
}
