package db

import "time"

// settleWaits decides whether the lock waits in the report are a fault. It runs
// after the edges are known and before anything is flagged.
//
// Waiting for a row lock is how a busy database works. One reading of a healthy
// one, eight clients updating the same row, found a waiter 30 times out of 30,
// and each was reported as blocked, CRITICAL in doctor (F70). What is broken is
// a wait that lasts. When none has reached the threshold there are no edges to
// report, only a count. When one has, all of them stay: the short waits behind
// it belong to the same pile-up.
func (r *Report) settleWaits(threshold time.Duration) {
	waiting := 0
	for _, s := range r.Sessions {
		if len(s.BlockedBy) == 0 {
			continue
		}
		if s.waitUnknown || s.LockWait >= threshold {
			return
		}
		waiting++
	}
	r.MomentaryWaits = waiting
	r.Blocking = nil
}

// stuck reports whether s belongs to a blocking chain, once waits are settled.
func (r *Report) stuck(s *Session) bool { return len(s.BlockedBy) > 0 && len(r.Blocking) > 0 }
