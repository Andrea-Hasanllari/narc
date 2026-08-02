package conns

import (
	"strings"
	"testing"
	"time"
)

func est(info *TCPInfo) *Socket {
	return &Socket{
		Proto: "tcp", State: "ESTABLISHED",
		RemoteAddr: "10.0.0.9", RemotePort: 5432,
		Info: info,
	}
}

func hasFlag(s *Socket, f string) bool {
	for _, x := range s.Flags {
		if x == f {
			return true
		}
	}
	return false
}

// The discriminator the whole feature rests on. Both of these have been silent
// for the same 25 seconds; only one is broken. Staged for real by
// docs/demo/deadpeer.sh, and these are the numbers that came back from it.
func TestIdleAndDeadLookIdenticalExceptForUnacked(t *testing.T) {
	o := DefaultOptions()

	idle := est(&TCPInfo{Unacked: 0, Retransmits: 0, LastAckRecv: 24994})
	if v := judgeTCPInfo(idle, o); v != peerFine {
		t.Errorf("an idle connection was judged %v — this is what every database pool "+
			"looks like, and flagging it would get narc switched off", v)
	}
	if len(idle.Flags) != 0 {
		t.Errorf("idle connection was flagged: %v", idle.Flags)
	}

	dead := est(&TCPInfo{Unacked: 10, Retransmits: 6, Backoff: 6, CAState: 4, LastAckRecv: 25011})
	if v := judgeTCPInfo(dead, o); v != peerDead {
		t.Fatalf("a genuinely dead peer was judged %v", v)
	}
	if !hasFlag(dead, "dead-peer") {
		t.Errorf("flags = %v", dead.Flags)
	}
	if !strings.Contains(dead.Remedy, "keepalive") {
		t.Errorf("remedy should say how to detect this sooner: %q", dead.Remedy)
	}
	if !strings.Contains(dead.Remedy, "10.0.0.9:5432") {
		t.Errorf("remedy should name the peer: %q", dead.Remedy)
	}
}

// Silence alone is never enough, however long it goes on.
func TestLongSilenceWithNothingInFlightIsNeverDead(t *testing.T) {
	o := DefaultOptions()
	for _, ms := range []uint32{30_000, 600_000, 86_400_000} {
		s := est(&TCPInfo{Unacked: 0, Retransmits: 9, LastAckRecv: ms})
		if v := judgeTCPInfo(s, o); v == peerDead {
			t.Errorf("silence of %dms with nothing in flight was called dead", ms)
		}
	}
}

// Both conditions are required: retries without silence is a lossy path that is
// still working, silence without retries is a connection nobody is using.
func TestDeadPeerNeedsBothRetriesAndSilence(t *testing.T) {
	o := DefaultOptions()

	retriesButAcking := est(&TCPInfo{Unacked: 4, Retransmits: 6, LastAckRecv: 200})
	if judgeTCPInfo(retriesButAcking, o) == peerDead {
		t.Error("a lossy but live path was called dead — acks are still arriving")
	}

	silentButNoRetries := est(&TCPInfo{Unacked: 4, Retransmits: 0, LastAckRecv: 60_000})
	if judgeTCPInfo(silentButNoRetries, o) == peerDead {
		t.Error("called dead with no retransmissions to prove the kernel tried")
	}
}

// A closed receive window is the peer's *application* being stuck, which is a
// different fault with a different fix — it must not be reported as the peer
// having vanished.
func TestZeroWindowIsItsOwnFinding(t *testing.T) {
	s := est(&TCPInfo{Probes: 4, Unacked: 0, LastAckRecv: 30_000})
	if v := judgeTCPInfo(s, DefaultOptions()); v != peerStalled {
		t.Fatalf("verdict = %v, want stalled", v)
	}
	if hasFlag(s, "dead-peer") {
		t.Error("a stuck peer application was reported as a dead peer")
	}
	if !hasFlag(s, "zero-window") {
		t.Errorf("flags = %v", s.Flags)
	}
	if !strings.Contains(s.Remedy, "not the network") {
		t.Errorf("remedy should point away from the network: %q", s.Remedy)
	}
}

// Only ESTABLISHED connections have a peer that can be dead, and only the
// netlink path supplies tcp_info at all — the /proc fallback has none.
func TestNonEstablishedAndMissingInfoAreIgnored(t *testing.T) {
	o := DefaultOptions()
	deadish := &TCPInfo{Unacked: 9, Retransmits: 9, LastAckRecv: 99_999}

	for _, state := range []string{"CLOSE_WAIT", "TIME_WAIT", "LISTEN", "SYN_SENT"} {
		s := est(deadish)
		s.State = state
		if v := judgeTCPInfo(s, o); v != peerFine {
			t.Errorf("state %s judged %v", state, v)
		}
	}
	noInfo := est(nil)
	if v := judgeTCPInfo(noInfo, o); v != peerFine {
		t.Errorf("a socket with no tcp_info (the /proc path) was judged %v", v)
	}
}

// The report-level flag is what doctor and a human scanning output actually see.
func TestReportFlagNamesHalfOpenConnections(t *testing.T) {
	r := &Report{}
	for i := 0; i < 2; i++ {
		r.Sockets = append(r.Sockets, *est(&TCPInfo{
			Unacked: 3, Retransmits: 5, LastAckRecv: 30_000,
		}))
	}
	r.analyze(DefaultOptions())

	var found bool
	for _, f := range r.Flags {
		if strings.Contains(f, "half-open") && strings.Contains(f, "2 connection") {
			found = true
		}
	}
	if !found {
		t.Errorf("report flags = %v", r.Flags)
	}
}

// Thresholds are options so a site with a genuinely lossy link can raise them.
func TestThresholdsAreConfigurable(t *testing.T) {
	o := DefaultOptions()
	o.DeadPeerRetransmits = 9
	o.DeadPeerSilence = time.Minute

	s := est(&TCPInfo{Unacked: 4, Retransmits: 6, LastAckRecv: 25_000})
	if judgeTCPInfo(s, o) == peerDead {
		t.Error("raised thresholds were ignored")
	}
}
