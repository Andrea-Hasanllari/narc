package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

// F98: a replica called nonblocking-1 made its lag CRITICAL. F97: its remedy was
// to pick a victim.
func TestOnlyTheLockQueueBlocks(t *testing.T) {
	r := &Report{
		Engine:   Postgres,
		Sessions: []Session{{PID: 2, Flags: []string{"blocked"}}, {PID: 3, Flags: []string{"idle-in-txn"}}},
		Blocking: []BlockingChain{{BlockerPID: 3, BlockedPID: 2}},
		Replicas: []ReplicaState{{App: "1 blocking edge\x1b", LagBytes: 1, LagTime: time.Hour}},
	}
	(&pgCollector{opts: DefaultOptions()}).flag(r)
	r, _ = plainCollector{fixedReport{r}}.Collect(context.Background())
	if len(r.Flags) != 3 {
		t.Fatalf("flags %q", r.Flags)
	}
	for _, f := range r.Flags {
		replica := strings.HasPrefix(f, "replica ")
		if got, want := r.Blocks(f), f == "1 blocking edge (1 session waiting)"; got != want {
			t.Errorf("%q blocks: %v", f, got)
		}
		if strings.Contains(r.Remedy(f), "victim") == replica {
			t.Errorf("%q: remedy %q", f, r.Remedy(f))
		}
	}
	if (&Report{}).Blocks("") {
		t.Error("an empty flag blocks")
	}
}
