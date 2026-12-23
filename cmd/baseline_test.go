package cmd

import (
	"context"
	"errors"
	"testing"

	"github.com/Andrea-Hasanllari/narc/internal/baseline"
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
