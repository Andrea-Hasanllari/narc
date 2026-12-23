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

// The values are what Linux 7.3 reported for a staged peer (F111): one that
// reads nothing, one that vanished under keepalive, and one that vanished while
// its buffer was full.
func TestProbesTellAFullBufferFromAPeerThatIsGone(t *testing.T) {
	for _, tc := range []struct {
		name    string
		tx      int
		info    TCPInfo
		flag    string
		verdict peerVerdict
	}{
		{"buffer full, peer answers", 21336, TCPInfo{Backoff: 4, LastAckRecv: 1660}, "zero-window", peerStalled},
		{"keepalive answered", 0, TCPInfo{LastAckRecv: 891}, "", peerFine},
		{"keepalive unanswered", 0, TCPInfo{Probes: 14, LastAckRecv: 14914 + 1000}, "dead-peer", peerDead},
		{"buffer full, then gone", 21336, TCPInfo{Probes: 3, Backoff: 7, LastAckRecv: 28000}, "dead-peer", peerDead},
		{"buffer full, silent since a moment ago", 21336, TCPInfo{Probes: 2, Backoff: 6, LastAckRecv: 18688}, "peer-slow", peerStalled},
		{"one probe on its way", 0, TCPInfo{Probes: 1, LastAckRecv: 7200000}, "", peerFine},
		{"buffer full for a moment", 5000, TCPInfo{Backoff: 1, LastAckRecv: 200}, "", peerFine},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := est(&tc.info)
			s.TxQueue = tc.tx
			if got := judgeTCPInfo(s, DefaultOptions()); got != tc.verdict || (tc.flag != "" && !hasFlag(s, tc.flag)) || (tc.flag == "" && len(s.Flags) > 0) {
				t.Errorf("verdict %v, flags %v", got, s.Flags)
			}
			if blamesApp := strings.Contains(s.Remedy, "not the network"); blamesApp != (tc.flag == "zero-window") {
				t.Errorf("remedy: %q", s.Remedy)
			}
		})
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
