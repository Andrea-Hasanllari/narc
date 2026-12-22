package db

import (
	"testing"
	"time"
)

func TestOnlyALockWaitThatLastsIsBlocking(t *testing.T) {
	waiter := func(pid int, waited time.Duration) Session {
		return Session{PID: pid, BlockedBy: []int{1}, LockWait: waited}
	}
	unknown := waiter(2, 0)
	unknown.waitUnknown = true
	for _, tc := range []struct {
		name      string
		sessions  []Session
		edges     int
		momentary int
	}{
		{"nobody waits", []Session{{PID: 2}}, 0, 0},
		{"a busy row", []Session{waiter(2, 4*time.Millisecond), waiter(3, 900*time.Millisecond)}, 0, 2},
		{"a wait that lasts", []Session{waiter(2, time.Second)}, 1, 0},
		{"a pile-up keeps its newest waiter", []Session{waiter(2, time.Minute), waiter(3, time.Millisecond)}, 2, 0},
		{"no way to tell for how long", []Session{unknown}, 1, 0},
	} {
		r := &Report{Sessions: tc.sessions}
		for _, s := range r.Sessions {
			for _, b := range s.BlockedBy {
				r.Blocking = append(r.Blocking, BlockingChain{BlockerPID: b, BlockedPID: s.PID})
			}
		}
		r.settleWaits(time.Second)
		if len(r.Blocking) != tc.edges || r.MomentaryWaits != tc.momentary {
			t.Errorf("%s: %d edges and %d momentary, want %d and %d", tc.name, len(r.Blocking), r.MomentaryWaits, tc.edges, tc.momentary)
		}
		for i := range r.Sessions {
			if s := &r.Sessions[i]; r.stuck(s) != (tc.edges > 0) && len(s.BlockedBy) > 0 {
				t.Errorf("%s: pid %d stuck = %v", tc.name, s.PID, r.stuck(s))
			}
		}
	}
}
