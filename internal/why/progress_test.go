package why

import (
	"context"
	"net"
	"testing"
	"time"
)

// The live view draws whatever Progress last said, so the events must arrive
// in walk order, never lose a decided layer, and never report a layer as in
// flight after it has been decided.
func TestProgressFollowsTheWalk(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close() // refused: a quick, fully local walk

	var events []Progress
	opts := Options{Timeout: 5 * time.Second, NoPath: true, NoSelf: true,
		Progress: func(p Progress) { events = append(events, p) }}
	r := Run(context.Background(), Target{Host: "127.0.0.1", Port: port, IsAddr: true}, opts)

	if len(events) == 0 || events[0].Active != LayerDNS {
		t.Fatalf("first event should start DNS, got %+v", events)
	}
	prev := 0
	for i, e := range events {
		if len(e.Layers) < prev {
			t.Fatalf("event %d lost a decided layer: %d after %d", i, len(e.Layers), prev)
		}
		prev = len(e.Layers)
		for _, l := range e.Layers {
			if l.Name == e.Active {
				t.Errorf("event %d: %s is both decided and in flight", i, l.Name)
			}
		}
	}
	last := events[len(events)-1]
	if len(last.Layers) != len(r.Layers) {
		t.Errorf("last event has %d layers, the report %d", len(last.Layers), len(r.Layers))
	}
}
