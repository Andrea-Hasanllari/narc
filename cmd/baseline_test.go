package cmd

import (
	"context"
	"errors"
	"testing"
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
