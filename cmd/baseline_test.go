package cmd

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/Andrea-Hasanllari/narc/internal/baseline"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// F114: Ctrl-C during the sweep stored half an inventory as the reference, and
// drift reported every host after it as gone.
func TestACancelledSweepIsNoInventory(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if hosts, err := sweepHosts(ctx, "127.0.0.0/30"); !errors.Is(err, context.Canceled) {
		t.Errorf("%d hosts, err %v", len(hosts), err)
	}
}

func TestIdenticalNeedsBothSidesRead(t *testing.T) {
	whole, part := &baseline.Baseline{}, &baseline.Baseline{Unread: []string{"tcp6"}}
	same, differs := &baseline.Report{}, &baseline.Report{Changes: []baseline.Change{{}}}
	for _, tc := range []struct {
		r    *baseline.Report
		b    *baseline.Baseline
		want int
	}{{same, whole, 0}, {differs, whole, 1}, {differs, part, 1}, {same, part, ExitFailed}} {
		var e ExitError
		errors.As(compareExit(tc.r, whole, tc.b), &e)
		if e.Code != tc.want {
			t.Errorf("exit %d, want %d", e.Code, tc.want)
		}
	}
}

// F139: every address of the subnet was a host.
func TestASilentAddressIsNoHostInABaseline(t *testing.T) {
	silent, there := scan.Host{IP: "192.0.2.1"}, scan.Host{IP: "192.0.2.2", Alive: true}
	if got := answered(sweepOf(silent, there)); len(got) != 1 || got[0].IP != there.IP {
		t.Errorf("got %+v", got)
	}
	if answered(sweepOf(silent)) == nil {
		t.Error("a sweep that found nothing reads as no sweep")
	}
}

func sweepOf(hosts ...scan.Host) <-chan scan.Host {
	ch := make(chan scan.Host, len(hosts))
	for _, h := range hosts {
		ch <- h
	}
	close(ch)
	return ch
}

// F153: "nothing has changed" was printed when a part could not be read.
func TestDriftSaysNothingChangedOnlyWhenAllWasRead(t *testing.T) {
	for _, part := range []bool{false, true} {
		was := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = w
		printDrift(&baseline.Report{}, &baseline.Baseline{}, part)
		os.Stdout = was
		w.Close()
		out, _ := io.ReadAll(r)
		if strings.Contains(string(out), "nothing has changed") == part {
			t.Errorf("partly %v: %s", part, out)
		}
	}
}
