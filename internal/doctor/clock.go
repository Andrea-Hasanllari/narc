package doctor

import (
	"context"
	"fmt"
	"time"
)

// Clock (DOC-CHK-07). A clock minutes off breaks TLS, Kerberos and one-time
// codes, and every one of them reports it as something else ("certificate not
// yet valid", "authentication failed"). Two facts: whether anything is keeping
// the clock in sync (the kernel's own flag, set by chrony / timesyncd / ntpd),
// and how far off it is from the Date of the portal probe's answer — a
// one-second clock, which is plenty to say "4 minutes".

const (
	clockWarn = 2 * time.Minute // TOTP, Kerberos (5 min) start failing around here
	clockCrit = time.Hour       // certificates issued today read as not yet valid
)

type clockFacts struct {
	known  bool // the kernel's sync state could be read
	synced bool
	offset time.Duration // local − reference; valid if haveRef
	ref    bool
	rtt    time.Duration
}

func checkClock(ctx context.Context, r *Report, _ Options) {
	f := clockFacts{}
	f.synced, f.known = kernelSynced()
	// A portal's Date is the portal's clock, not the world's.
	if p := r.probeWeb(ctx); p != nil && p.err == nil && !p.date.IsZero() && p.status == 204 {
		f.ref, f.offset, f.rtt = true, p.local.Sub(p.date), p.rtt
	}
	if !f.known && !f.ref {
		r.skip("clock: no sync state (adjtimex) and no reference time")
		return
	}
	if fd := judgeClock(f); fd != nil {
		r.add(*fd)
		return
	}
	switch {
	case f.ref && f.synced:
		r.ok("clock is in sync (within %s of the internet)", clockSlack(f))
	case f.ref:
		r.ok("clock is within %s of the internet", clockSlack(f))
	default:
		r.ok("clock is in sync")
	}
}

func judgeClock(f clockFacts) *Finding {
	if f.ref {
		off := f.offset
		ahead := "ahead"
		if off < 0 {
			off, ahead = -off, "behind"
		}
		// The reference has one-second resolution and the request takes time;
		// anything under that is not an offset.
		if off > clockWarn {
			sev, why := Warning, "one-time codes, Kerberos and some APIs reject a clock this far off"
			if off >= clockCrit {
				sev, why = Critical, "certificates issued recently read as not yet valid, so HTTPS fails"
			}
			remedy := "turn time sync on: timedatectl set-ntp true (then timedatectl timesync-status)"
			if f.known && f.synced {
				remedy = "the clock reports itself synchronised but is wrong: check what it syncs from " +
					"(chronyc sources, or timedatectl timesync-status) — a LAN time server may be off"
			}
			fd := NewFinding(sev, "clock",
				fmt.Sprintf("the clock is %s %s", humanOffset(off), ahead), remedy).
				WithDetail("%s; compared with the Date of an internet server's answer", why)
			return &fd
		}
	}
	if f.known && !f.synced {
		fd := NewFinding(Info, "clock", "nothing is keeping the clock in sync",
			"timedatectl set-ntp true, or start chronyd — a free-running clock drifts seconds a day")
		if f.ref {
			fd = fd.WithDetail("it is within %s of the internet today", clockSlack(f))
		}
		return &fd
	}
	return nil
}

// clockSlack is what "within" can honestly claim: the offset rounded up to the
// reference's resolution plus the request's own time.
func clockSlack(f clockFacts) string {
	off := f.offset
	if off < 0 {
		off = -off
	}
	s := (off + f.rtt + time.Second).Truncate(time.Second)
	return s.String()
}

func humanOffset(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Round(24*time.Hour).Hours()/24))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Round(time.Hour).Hours()))
	case d >= 2*time.Minute:
		return fmt.Sprintf("%d minutes", int(d.Round(time.Minute).Minutes()))
	default:
		return d.Truncate(time.Second).String()
	}
}
