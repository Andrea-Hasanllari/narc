// Package conns is narc's socket/connection inspector: the OS-level companion
// to the db one-shot. It reads the kernel's connection tables, attributes each
// socket to its owning process, and flags the states that mean something is
// wrong — CLOSE_WAIT pileups (an app leaking sockets), TIME_WAIT / ephemeral
// exhaustion (port pressure), and SYN storms (a broken path or a flood).
//
// Read-only by design: narc never kills a socket, injects an RST, or restarts
// a service. It identifies the bad socket and prints the exact remediation
// command for you to run with your own tools.
package conns

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// TCP connection states, spelled the way ss/netstat report them. The map keys
// are the two-hex-digit codes the kernel exposes in /proc/net/tcp.
var tcpStates = map[string]string{
	"01": "ESTABLISHED",
	"02": "SYN_SENT",
	"03": "SYN_RECV",
	"04": "FIN_WAIT1",
	"05": "FIN_WAIT2",
	"06": "TIME_WAIT",
	"07": "CLOSE",
	"08": "CLOSE_WAIT",
	"09": "LAST_ACK",
	"0A": "LISTEN",
	"0B": "CLOSING",
	"0C": "NEW_SYN_RECV",
}

// Socket is one entry from the kernel connection table, attributed to a process
// where narc can see the /proc/<pid>/fd link (i.e. same host, sufficient privs).
type Socket struct {
	Proto      string   `json:"proto"` // tcp | tcp6 | udp | udp6
	LocalAddr  string   `json:"local_addr"`
	LocalPort  int      `json:"local_port"`
	RemoteAddr string   `json:"remote_addr,omitempty"`
	RemotePort int      `json:"remote_port,omitempty"`
	State      string   `json:"state"`
	Inode      uint64   `json:"inode"`
	UID        int      `json:"uid"`
	RxQueue    int      `json:"rx_queue"` // bytes the app hasn't read (recv backlog)
	TxQueue    int      `json:"tx_queue"` // bytes not yet acked by the peer (send backlog)
	PID        int      `json:"pid,omitempty"`
	Process    string   `json:"process,omitempty"`
	Unit       string   `json:"unit,omitempty"`   // owning systemd unit, via the socket's cgroup
	Flags      []string `json:"flags"`            // per-socket anomalies
	Remedy     string   `json:"remedy,omitempty"` // copy-pasteable fix — NOT executed by narc

	// Info is the kernel's own view of a TCP connection's health, from
	// INET_DIAG_INFO. Only present on the netlink path — /proc/net/tcp carries
	// none of it — and only for TCP.
	Info *TCPInfo `json:"tcp_info,omitempty"`

	// cgroupID is what the kernel reports over netlink; cgroupPath is that id
	// resolved against the cgroup tree. Both are unset on the /proc fallback
	// path, which has no cgroup information to offer.
	cgroupID   uint64
	cgroupPath string
}

// TCPInfo is the subset of struct tcp_info that says something about whether
// the far end is still there.
//
// This is what makes the half-open dead-peer flag possible, and it is the one
// socket anomaly no general-purpose tool reports. A connection whose peer has
// vanished — the machine was powered off, a firewall dropped the state, a NAT
// table expired — stays ESTABLISHED on this side indefinitely. `ss` shows it as
// healthy. The application shows it as healthy. It is holding a slot in a
// connection pool and will do so until the kernel gives up, which can be
// fifteen minutes or never.
//
// The kernel already knows. It has been retransmitting the same segment with
// exponential backoff and getting nothing back, and these counters say so.
type TCPInfo struct {
	// CAState is the congestion-control state: 0 open, 1 disorder, 2 CWR,
	// 3 recovery, 4 loss. 4 means the kernel has given up on fast recovery.
	CAState uint8 `json:"ca_state"`
	// Retransmits is how many times the *current* segment has been retried.
	// This resets on success, so a non-zero value means trouble right now
	// rather than trouble at some point in the past.
	Retransmits uint8 `json:"retransmits"`
	// Probes is how many probes in a row got no answer: keepalives on an idle
	// connection, window probes on one whose peer had a full buffer. Any ACK
	// sets it back to 0, so a peer that is only slow never shows here.
	Probes uint8 `json:"probes"`
	// Backoff is how often the timer has doubled its wait. With nothing in
	// flight and data waiting to be sent, that is a peer whose buffer is full.
	Backoff uint8 `json:"backoff"`

	RTO uint32 `json:"rto_us"`
	RTT uint32 `json:"rtt_us"`
	// Unacked is segments in flight that have not been acknowledged. Zero means
	// we are not waiting on the peer for anything, which is the single most
	// important distinction this struct supports — see analyzeTCPInfo.
	Unacked      uint32 `json:"unacked"`
	Retrans      uint32 `json:"retrans"`
	TotalRetrans uint32 `json:"total_retrans"`

	// Milliseconds since each event. LastAckRecv is the one that matters: it is
	// how long the far end has been silent while we were waiting for it.
	LastDataSent uint32 `json:"last_data_sent_ms"`
	LastDataRecv uint32 `json:"last_data_recv_ms"`
	LastAckRecv  uint32 `json:"last_ack_recv_ms"`
}

// ProcPressure aggregates one process's socket footprint when it trips a
// threshold — the "who's hogging / who's leaking" view.
type ProcPressure struct {
	PID         int      `json:"pid"`
	Process     string   `json:"process,omitempty"`
	Total       int      `json:"total"`
	CloseWait   int      `json:"close_wait,omitempty"`
	SynSent     int      `json:"syn_sent,omitempty"`
	Established int      `json:"established,omitempty"`
	Flags       []string `json:"flags"`
	Remedy      string   `json:"remedy,omitempty"`
	// LocalPort is set with the syn-sent-local flag: the port on this host the
	// stuck connects are aimed at.
	LocalPort int `json:"local_port,omitempty"`
	// remedies has one per flag. Remedy is the first of them.
	remedies map[string]string
}

func (p *ProcPressure) flag(name, remedy string) {
	p.Flags = append(p.Flags, name)
	if p.Remedy == "" {
		p.Remedy = remedy
	}
	if p.remedies == nil {
		p.remedies = map[string]string{}
	}
	p.remedies[name] = remedy
}

// Report is one socket-inspector snapshot.
type Report struct {
	Host        string         `json:"host,omitempty"`
	CollectedAt time.Time      `json:"collected_at"`
	Sockets     []Socket       `json:"sockets"`
	Pressure    []ProcPressure `json:"pressure"` // flagged processes
	Flags       []string       `json:"flags"`    // report-level red-flag summary

	// listeners and local are for analysis only: the LISTEN sockets (kept
	// even when IncludeListen leaves them out of Sockets) and a test for "this
	// is one of this host's own addresses". A connection stuck in SYN_SENT to
	// this host is not a route or firewall problem between two machines, and
	// these are what let analyze say what it is instead (BUG-11).
	listeners []Socket
	local     func(addr string) bool
	attribute func([]Socket) // fills PID/Process on listeners, on demand
	hostWide  []Fault        // the ones that belong to no process
	// again reads the table a second time, a moment later, and has the ends of
	// every connection that is still waiting to be accepted. Nil without one.
	again func() map[[2]string]bool
}

// Options tunes what counts as a red flag and what to include.
type Options struct {
	CloseWait     int  // CLOSE_WAIT on one process at or above this → leak pileup
	TimeWait      int  // total TIME_WAIT at or above this → ephemeral-port pressure
	SynSent       int  // SYN_SENT on one process at or above this → path broken
	SynRecv       int  // total SYN_RECV at or above this → backlog stall / SYN flood
	SocketHog     int  // total sockets on one process at or above this → fd pressure
	IncludeListen bool // include LISTEN sockets (off by default: they're not the problem)
	IncludeUDP    bool // include UDP sockets

	// DeadPeerRetransmits is how many times the *current* segment must have been
	// retried before narc will call a peer dead. Three is roughly 7 seconds of
	// exponential backoff, which no healthy path produces.
	DeadPeerRetransmits uint8
	// DeadPeerSilence is how long the far end must have gone without acking
	// data that is in flight. Both conditions are required.
	DeadPeerSilence time.Duration

	// OneLook leaves out the second look at a service that does not accept: for a
	// caller that has no use for the verdict and no time to wait for it.
	OneLook bool

	// Dumped, when set, is called once the kernel's socket table has been
	// read and before the slow attribution to processes begins. It lets a
	// caller that is about to open connections of its own wait until the
	// picture it gets back cannot contain them.
	Dumped func()
}

// DefaultOptions returns field-sane thresholds.
func DefaultOptions() Options {
	return Options{
		CloseWait: 10,
		TimeWait:  2000,
		SynSent:   20,
		SynRecv:   100,
		SocketHog: 200,

		DeadPeerRetransmits: 3,
		DeadPeerSilence:     15 * time.Second,
	}
}

// Collector reads a host's connection table and produces a Report. Read-only;
// callers must Close it (SSH/WinRM backends hold a session).
type Collector interface {
	Collect(ctx context.Context) (*Report, error)
	Close() error
}

// Local returns a Collector for the host narc is running on.
func Local(opts Options) (Collector, error) { return newLocal(opts) }

// ownerLabel names the thing a finding is about. The process name and pid stay
// first because that is what the reader is looking for; the unit is appended
// when it says something the comm doesn't — a comm of "python3" is useless on a
// box running six of them, and "python3(1234) in cleanup.service" is not.
func ownerLabel(proc string, pid int, unit string) string {
	base := fmt.Sprintf("%s(%d)", proc, pid)
	if proc == "" {
		base = fmt.Sprintf("pid %d", pid)
	}
	if unit != "" {
		return base + " in " + unit
	}
	return base
}

// restartCommand returns the exact systemctl invocation for the unit owning a
// socket, or "" when there isn't one narc is willing to name.
//
// Three things have to be right, and getting any of them wrong prints a
// confident instruction that damages the box:
//
//   - A `.scope` is not restartable. systemd did not start it — it adopted a
//     process someone else forked — so there is nothing to restart.
//   - A user unit needs `--user`. Without the flag systemctl looks in the
//     system manager, finds nothing, and the operator concludes narc named a
//     unit that doesn't exist.
//   - The enclosing unit of a user session is `user@1000.service`, which *is* a
//     system service. Naming it would tell you to log the user out to fix a
//     leaking app. It is excluded explicitly.
//
// Anything else returns "", and the caller falls back to advice that is
// honestly generic rather than precisely wrong.
//
// This lives with the rest of the remedy catalog rather than beside the cgroup
// reader, because it is a judgement about what narc is willing to tell you to
// run — the same class of decision as the strings below, and equally Linux-only.
func restartCommand(cgroupPath, unit string) string {
	if unit == "" || !strings.HasSuffix(unit, ".service") {
		return ""
	}
	if strings.HasPrefix(unit, "user@") {
		return "" // the session manager, not the workload
	}
	// A user unit sits under .../user@<uid>.service/ in the cgroup tree.
	if i := strings.Index(cgroupPath, "/user@"); i >= 0 &&
		strings.Contains(cgroupPath[i:], ".service/") {
		return "systemctl --user restart " + quoted(unit)
	}
	if strings.HasPrefix(cgroupPath, "/system.slice/") {
		return "systemctl restart " + quoted(unit)
	}
	return ""
}

// quoted is a unit name as a shell takes it: systemd writes "-" inside a name as
// \x2d, and a bare backslash is lost on the way.
func quoted(unit string) string {
	if strings.Contains(unit, `\`) {
		return "'" + unit + "'"
	}
	return unit
}

// restartAdvice renders "here is how you restart the thing that owns this",
// which is the single most-used line narc prints. Three cases, in descending
// order of how specific narc can honestly be:
//
//	a system service   → systemctl restart nginx.service   (or: kill 1234)
//	a known non-service→ kill 1234   (owner: app-code-8686.scope, not a systemd unit)
//	nothing known      → kill 1234   (or: systemctl restart <svc>)
//
// The third case is the placeholder that shipped for months. It is now only
// reached when narc genuinely cannot tell.
func restartAdvice(pid int, unit, cgroupPath string) string {
	if cmd := restartCommand(cgroupPath, unit); cmd != "" {
		return fmt.Sprintf("%s   (or: kill %d)", cmd, pid)
	}
	if unit != "" {
		return fmt.Sprintf("kill %d   (owner: %s — not a restartable systemd service)", pid, unit)
	}
	return fmt.Sprintf("kill %d   (or: systemctl restart <svc>)", pid)
}

// peerVerdict is what tcp_info says about the far end.
type peerVerdict int

const (
	peerFine peerVerdict = iota
	peerStalled
	peerDead
)

// zeroWindowBackoff is how many doublings make a full buffer worth a flag. A
// buffer that is full for a moment is flow control doing its job; three
// doublings are at least 1.4 s at the kernel's smallest timeout. Reasoned, not
// measured.
const zeroWindowBackoff = 3

// judgeTCPInfo is the half-open dead-peer check — the socket anomaly no
// general-purpose tool reports, and the reason narc asks the kernel for
// INET_DIAG_INFO at all.
//
// A peer that vanished (powered off, firewall state dropped, NAT entry expired)
// leaves this side ESTABLISHED indefinitely. `ss` shows it healthy. The
// application shows it healthy. It holds a connection-pool slot until the kernel
// finally gives up, which can be fifteen minutes or never.
//
// # The false positive that would sink this
//
// An idle connection looks superficially identical: nothing received for a long
// time. A database pool holds dozens of them, deliberately, for hours. If narc
// flagged those it would fire on every healthy server in existence and be turned
// off within a day.
//
// The distinction is **whether the peer was asked**, by data in flight (Unacked)
// or by the kernel's own probes. A connection with nothing in flight is not
// waiting on the peer for anything, so the peer's silence proves nothing — it
// was never asked. Only when we have unacknowledged data *and* the kernel has
// retried it *and* nothing has come back is the far end demonstrably gone. All
// three are required, and the retry count is the current segment's (it resets on
// success), so this reports trouble now rather than trouble at some point in the
// past.
func judgeTCPInfo(s *Socket, o Options) peerVerdict {
	if s.Info == nil || s.State != "ESTABLISHED" {
		return peerFine
	}
	i := s.Info

	silence := time.Duration(i.LastAckRecv) * time.Millisecond

	// The kernel asked the peer whether it is still there, several times, and
	// got nothing. An idle connection with keepalive ends up here when its peer
	// is gone. It used to be reported as a peer with a full buffer: "the
	// application on that side is stuck, not the network" (F111).
	if i.Probes >= o.DeadPeerRetransmits && silence >= o.DeadPeerSilence {
		s.Flags = append(s.Flags, "dead-peer")
		s.Remedy = fmt.Sprintf("half-open: %s:%d has not answered the last %s, silent for %s. "+
			"The peer is gone (powered off, firewall state dropped, NAT entry expired) but this side still reads "+
			"ESTABLISHED. The kernel closes it when the probes run out; to free it now, restart the client",
			s.RemoteAddr, s.RemotePort, words.Count(int(i.Probes), "probe"), silence.Round(time.Second))
		return peerDead
	}

	// Data is waiting, nothing is in flight, and the timer keeps doubling: the
	// peer answers, and each time says that its buffer is still full. That is
	// the far *application* not reading its socket.
	if s.TxQueue > 0 && i.Unacked == 0 && i.Backoff >= zeroWindowBackoff {
		if i.Probes > 1 {
			// It has stopped answering, too recently to call it gone.
			s.Flags = append(s.Flags, "peer-slow")
			return peerStalled
		}
		s.Flags = append(s.Flags, "zero-window")
		s.Remedy = fmt.Sprintf("the peer at %s:%d has advertised a full receive buffer and stopped draining it "+
			"— the application on that side is stuck or too slow, not the network", s.RemoteAddr, s.RemotePort)
		return peerStalled
	}

	if i.Unacked == 0 {
		// Idle. Nothing is in flight, so the peer owes us nothing and its
		// silence says nothing. This is the branch that keeps every pooled
		// connection on every healthy server out of the output.
		return peerFine
	}

	switch {
	case i.Retransmits >= o.DeadPeerRetransmits && silence >= o.DeadPeerSilence:
		s.Flags = append(s.Flags, "dead-peer")
		s.Remedy = fmt.Sprintf("half-open: %s:%d stopped answering %s ago with %s still in flight, "+
			"retried %d times. The peer is gone (powered off, firewall state dropped, NAT entry expired) but this "+
			"side still reads ESTABLISHED. Restart the client or shorten its keepalive: "+
			"net.ipv4.tcp_keepalive_time / SO_KEEPALIVE on the socket",
			s.RemoteAddr, s.RemotePort, silence.Round(time.Second), words.Count(int(i.Unacked), "segment"), i.Retransmits)
		return peerDead
	case i.Retransmits > 0 && silence >= 2*time.Second:
		s.Flags = append(s.Flags, "peer-slow")
		return peerStalled
	}
	return peerFine
}

// analyze walks the collected sockets, computes per-process pressure, and
// stamps flags + copy-pasteable remediation onto sockets and the report.
//
// NOTE: the remediation strings below are Linux advice (systemctl, net.ipv4.*,
// ulimit). They are plain strings, so no compiler or build tag will catch them
// on a port — a new platform needs its own catalog. See PORTING.md.
func (r *Report) analyze(o Options) {
	type agg struct {
		proc                             string
		unit, cgroup                     string
		total, closeWait, synSent, estab int
		idx                              []int // indices into r.Sockets
	}
	byPID := map[int]*agg{}
	var timeWait, synRecv int

	var deadPeers, stalled int
	for i := range r.Sockets {
		s := &r.Sockets[i]
		switch s.State {
		case "TIME_WAIT":
			timeWait++
		case "SYN_RECV", "NEW_SYN_RECV":
			synRecv++
		}
		switch judgeTCPInfo(s, o) {
		case peerDead:
			deadPeers++
		case peerStalled:
			stalled++
		}
		if s.PID == 0 {
			continue
		}
		a := byPID[s.PID]
		if a == nil {
			a = &agg{proc: s.Process}
			byPID[s.PID] = a
		}
		if a.unit == "" {
			a.unit, a.cgroup = s.Unit, s.cgroupPath
		}
		a.total++
		a.idx = append(a.idx, i)
		switch s.State {
		case "CLOSE_WAIT":
			a.closeWait++
		case "SYN_SENT":
			a.synSent++
		case "ESTABLISHED":
			a.estab++
		}
	}

	for _, pid := range slices.Sorted(maps.Keys(byPID)) { // the same order on each run
		a := byPID[pid]
		p := ProcPressure{PID: pid, Process: a.proc, Total: a.total,
			CloseWait: a.closeWait, SynSent: a.synSent, Established: a.estab}

		if a.closeWait >= o.CloseWait {
			p.flag("close-wait-pileup", "app is not close()ing sockets — restart it: "+restartAdvice(pid, a.unit, a.cgroup))
			for _, i := range a.idx {
				if r.Sockets[i].State == "CLOSE_WAIT" {
					r.Sockets[i].Flags = append(r.Sockets[i].Flags, "close-wait")
					r.Sockets[i].Remedy = fmt.Sprintf("leaked by %s — %s",
						ownerLabel(a.proc, pid, a.unit), restartAdvice(pid, a.unit, a.cgroup))
				}
			}
			r.Flags = append(r.Flags, fmt.Sprintf("close-wait pileup: %s ×%d",
				ownerLabel(a.proc, pid, a.unit), a.closeWait))
		}
		if a.synSent >= o.SynSent {
			for _, i := range a.idx {
				if r.Sockets[i].State == "SYN_SENT" {
					r.Sockets[i].Flags = append(r.Sockets[i].Flags, "syn-sent")
				}
			}
			if at, n, ok := r.localSynTarget(a.idx); ok {
				// The far end is this host. Nothing between two machines can be
				// at fault, and "check route + firewall" sent the reader to the
				// network for a service that is not accepting.
				why := r.localListenerReason(at)
				p.flag("syn-sent-local", why)
				p.LocalPort = int(at.Port())
				r.Flags = append(r.Flags, fmt.Sprintf("syn-sent to this host: %s ×%d to :%d (%s)",
					ownerLabel(a.proc, pid, a.unit), n, at.Port(), shortReason(why)))
			} else {
				p.flag("syn-sent-storm", fmt.Sprintf("%d half-open connects — peer unreachable/filtered: check route + firewall to the remote ports", a.synSent))
				r.Flags = append(r.Flags, fmt.Sprintf("syn-sent storm: %s ×%d (path likely broken)",
					ownerLabel(a.proc, pid, a.unit), a.synSent))
			}
		}
		if a.total >= o.SocketHog {
			p.flag("socket-hog", fmt.Sprintf("holding %d sockets — check for an fd/connection-pool leak; ulimit -n and lsof -p %d", a.total, pid))
			r.Flags = append(r.Flags, fmt.Sprintf("socket hog: %s holds %d sockets",
				ownerLabel(a.proc, pid, a.unit), a.total))
		}
		if len(p.Flags) > 0 {
			r.Pressure = append(r.Pressure, p)
		}
	}

	r.unowned(o)

	if timeWait >= o.TimeWait {
		r.wholeHost(fmt.Sprintf("time-wait: %d sockets", timeWait),
			"ephemeral-port pressure; widen net.ipv4.ip_local_port_range or enable net.ipv4.tcp_tw_reuse")
	}
	if deadPeers > 0 {
		r.Flags = append(r.Flags, fmt.Sprintf(
			"half-open: %s ESTABLISHED to a peer that has stopped answering — "+
				"they look healthy to the application and to ss, and will hold a pool slot until the kernel gives up", words.Count(deadPeers, "connection")))
	}
	if synRecv >= o.SynRecv {
		r.wholeHost(fmt.Sprintf("syn-recv: %d half-open inbound", synRecv),
			"accept() backlog stall or SYN flood; check the listener + net.ipv4.tcp_max_syn_backlog")
	}

	sort.Slice(r.Pressure, func(i, j int) bool {
		if r.Pressure[i].Total != r.Pressure[j].Total {
			return r.Pressure[i].Total > r.Pressure[j].Total
		}
		return r.Pressure[i].PID < r.Pressure[j].PID
	})
}

// unowned judges the sockets whose process narc may not see: another user's,
// without root. They were left out, so a leaking service was "no leaks" to
// everybody but its owner and root (F150). What they share is their unit, else
// the port they are served on, else the peer.
func (r *Report) unowned(o Options) {
	served := map[int]bool{}
	for _, l := range r.listeners {
		served[l.LocalPort] = true
	}
	type key struct{ state, who string }
	groups := map[key][]int{}
	waiting := map[netip.AddrPort][]int{} // by address: nobody has accepted them, so they have no owner at all
	for i, s := range r.Sockets {
		if s.PID != 0 || (s.State != "CLOSE_WAIT" && s.State != "SYN_SENT" && !s.neverAccepted()) {
			continue
		}
		if s.neverAccepted() {
			waiting[localEnd(s)] = append(waiting[localEnd(s)], i)
			continue
		}
		who := s.Unit
		switch {
		case who != "":
		case served[s.LocalPort]:
			who = "the service on :" + strconv.Itoa(s.LocalPort)
		default:
			who = "a process connected to " + net.JoinHostPort(s.RemoteAddr, strconv.Itoa(s.RemotePort))
			if s.State == "SYN_SENT" {
				who = "a process calling " + net.JoinHostPort(s.RemoteAddr, strconv.Itoa(s.RemotePort))
			}
		}
		k := key{s.State, who}
		groups[k] = append(groups[k], i)
	}
	const seeOwner = "narc may not see which process it is: sudo narc conns names it"
	var found []Fault
	for k, idx := range groups {
		first := &r.Sockets[idx[0]]
		f := Fault{Broken: true, Detail: seeOwner}
		flag := "close-wait"
		switch {
		case k.state == "CLOSE_WAIT" && len(idx) >= o.CloseWait:
			f.Title = fmt.Sprintf("%s is leaking sockets — %d in CLOSE_WAIT", k.who, len(idx))
			f.Remedy = "it is not close()ing sockets: find it with sudo narc conns, then restart it"
			if cmd := restartCommand(first.cgroupPath, first.Unit); cmd != "" {
				f.Remedy = "it is not close()ing sockets — restart it: " + cmd
			}
		case k.state == "SYN_SENT" && len(idx) >= o.SynSent:
			flag = "syn-sent"
			f.Title = fmt.Sprintf("%s can't reach its peer — %d connections stuck in SYN_SENT", k.who, len(idx))
			f.Remedy = fmt.Sprintf("the peer is unreachable or filtered: narc why %s",
				net.JoinHostPort(first.RemoteAddr, strconv.Itoa(first.RemotePort)))
			if at, _, own := r.localSynTarget(idx); own {
				f.Remedy = r.localListenerReason(at)
			}
		default:
			continue
		}
		for _, i := range idx {
			r.Sockets[i].Flags = append(r.Sockets[i].Flags, flag)
			r.Sockets[i].Remedy = f.Remedy
		}
		found = append(found, f)
	}
	found = append(found, r.notAccepted(waiting, o.CloseWait)...)
	slices.SortFunc(found, func(a, b Fault) int { return strings.Compare(a.Title, b.Title) })
	for _, f := range found {
		r.Flags = append(r.Flags, f.Title+" ("+f.Detail+")")
	}
	r.hostWide = append(r.hostWide, found...)
}

// stuckAfter is how long a connection must have waited to be accepted before
// narc looks a second time, and secondLook is how long after. Reasoned, not
// measured.
const (
	stuckAfter = 5 * time.Second
	secondLook = 3 * time.Second
	// shortWait is what a client may wait to be accepted without that being worth
	// a word: a server that empties its queue in batches has a queue in between.
	shortWait = time.Second
)

// notAccepted is the fault of a service whose clients connected, waited and went
// away before it called accept(). The kernel holds those sockets and no process
// does, so "leaking" is the wrong word and root can't name an owner (F158).
//
// A long wait alone only shows a queue: a service that takes one client a second
// has one too. It is stuck when none of them has left by the second look (F165).
func (r *Report) notAccepted(waiting map[netip.AddrPort][]int, enough int) []Fault {
	var at []netip.AddrPort
	for a, idx := range waiting {
		if r.justArrived(idx) {
			continue
		}
		// A short queue is full with fewer clients than the threshold (F172).
		l, ok := r.listenerAt(a)
		if len(idx) >= enough || ok && l.TxQueue > 0 && l.RxQueue >= l.TxQueue && r.longestWait(idx) >= stuckAfter {
			at = append(at, a)
		}
	}
	slices.SortFunc(at, netip.AddrPort.Compare)

	// The names first: looking them up is quick, and the second look, one for
	// all of them, may use up the time there is.
	type service struct{ who, remedy string }
	names := make([]service, len(at))
	look := false
	for i, a := range at {
		names[i].who, names[i].remedy = r.serviceAt(a)
		look = look || r.longestWait(waiting[a]) >= stuckAfter
	}
	var later map[[2]string]bool
	if look && r.again != nil {
		later = r.again()
	}

	var out []Fault
	for i, a := range at {
		idx := waiting[a]
		who, remedy, longest := names[i].who, names[i].remedy, r.longestWait(idx)
		idle := longest >= stuckAfter && !slices.ContainsFunc(idx, func(i int) bool { return !later[ends(r.Sockets[i])] })
		// A service that takes one client at a time and works on each for longer
		// than the second look accepts none in it either, and a restart would throw
		// that work away. Only a full queue is an outage by itself: the kernel turns
		// new clients away.
		l, ok := r.listenerAt(a)
		full := ok && l.TxQueue > 0 && l.RxQueue > l.TxQueue
		f := Fault{
			Broken: idle && full,
			Title:  fmt.Sprintf("%s accepted no client in %s — %s", who, secondLook, r.clients(idx)),
			Detail: fmt.Sprintf("the longest has waited %s: stuck, or busy with each client for longer than %s", longest.Round(time.Second), secondLook),
			Remedy: "if its log shows that it still finishes requests, it is overloaded and needs more workers; if not, " + remedy,
		}
		if f.Broken {
			f.Title = fmt.Sprintf("%s turns new clients away, its queue is full — %s", who, r.clients(idx))
			f.Detail = fmt.Sprintf("the longest has waited %s, and in %s it accepted none", longest.Round(time.Second), secondLook)
		}
		if !idle {
			f.Title = fmt.Sprintf("%s is slow to accept connections — %s", who, r.clients(idx))
			f.Detail = "busy for a moment, too slow for its clients, or stuck"
			f.Remedy = "run this again in 10 seconds; if they are still there, " + remedy
		}
		for _, i := range idx {
			r.Sockets[i].Flags = append(r.Sockets[i].Flags, "not-accepted")
			r.Sockets[i].Remedy = f.Remedy
		}
		out = append(out, f)
	}
	return out
}

// clients says how many wait to be accepted, and how many of them have gone.
func (r *Report) clients(idx []int) string {
	gone := 0
	for _, i := range idx {
		if r.Sockets[i].State == "CLOSE_WAIT" {
			gone++
		}
	}
	n := words.Count(len(idx), "client")
	switch gone {
	case len(idx):
		return n + " connected and gave up"
	case 0:
		return n + " connected and still " + words.Noun(len(idx), "waits", "wait")
	}
	return fmt.Sprintf("%s connected, and %d of them gave up", n, gone)
}

// justArrived is true when nobody has given up and nobody has waited long. A wait
// that is not known, as without tcp_info, does not count as short.
func (r *Report) justArrived(idx []int) bool {
	return !slices.ContainsFunc(idx, func(i int) bool {
		s := r.Sockets[i]
		return s.State == "CLOSE_WAIT" || s.Info == nil || time.Duration(s.Info.LastAckRecv)*time.Millisecond >= shortWait
	})
}

func (r *Report) longestWait(idx []int) (longest time.Duration) {
	for _, i := range idx {
		if info := r.Sockets[i].Info; info != nil {
			longest = max(longest, time.Duration(info.LastAckRecv)*time.Millisecond)
		}
	}
	return longest
}

// serviceAt names the service that listens on an address, and says how to get it
// going again.
func (r *Report) serviceAt(at netip.AddrPort) (who, remedy string) {
	port := int(at.Port())
	who = "the service on " + at.String()
	remedy = fmt.Sprintf("find it with sudo ss -lntp 'sport = :%d', see its log, then restart it", port)
	if l, ok := r.listenerAt(at); ok && l.Process != "" {
		on := at.String()
		if a, err := netip.ParseAddr(l.LocalAddr); err == nil && a.IsUnspecified() {
			on = ":" + strconv.Itoa(port)
		}
		who = fmt.Sprintf("%s(%d) on %s", l.Process, l.PID, on)
		switch {
		case l.Process == "systemd":
			// It holds the port for a unit that has not taken it over.
			who = "the service that systemd listens for on " + on
			list := "systemctl list-sockets"
			if l.PID != 1 {
				list = "systemctl --user list-sockets"
			}
			remedy = list + " names its unit: see that unit's log, then restart the unit"
		case l.PID == 1:
			remedy = "see its log for what it is stuck on, then restart its container"
		default:
			remedy = "see its log for what it is stuck on, then restart it: " + restartAdvice(l.PID, l.Unit, l.cgroupPath)
		}
	}
	return who, remedy
}

// stillWaiting has the ends of the connections that nobody has accepted.
func stillWaiting(socks []Socket) map[[2]string]bool {
	there := map[[2]string]bool{}
	for _, s := range socks {
		if s.neverAccepted() {
			there[ends(s)] = true
		}
	}
	return there
}

// neverAccepted is true for a connection that no process has: the kernel gives
// one its inode when a process accepts it, and not before.
func (s Socket) neverAccepted() bool {
	return s.PID == 0 && s.Inode == 0 && strings.HasPrefix(s.Proto, "tcp") && (s.State == "CLOSE_WAIT" || s.State == "ESTABLISHED")
}

// ends tells one connection from another.
func ends(s Socket) [2]string {
	return [2]string{net.JoinHostPort(s.LocalAddr, strconv.Itoa(s.LocalPort)), net.JoinHostPort(s.RemoteAddr, strconv.Itoa(s.RemotePort))}
}

// localEnd is the address and port that a socket has on this host.
func localEnd(s Socket) netip.AddrPort {
	a, _ := netip.ParseAddr(s.LocalAddr) // the zero Addr matches only a wildcard
	return netip.AddrPortFrom(a.Unmap(), uint16(s.LocalPort))
}

// listenerAt is the TCP listener that connections to this address arrive at, with
// its process if narc may see it. Two services can have one port on two
// addresses, and the first one found was named and given a "kill" (F164). When
// several processes share the socket's address, it is none of them for certain.
func (r *Report) listenerAt(at netip.AddrPort) (Socket, bool) {
	var best []Socket
	rank := 0
	for _, l := range r.listeners {
		if l.LocalPort != int(at.Port()) || !strings.HasPrefix(l.Proto, "tcp") {
			continue
		}
		a, err := netip.ParseAddr(l.LocalAddr)
		n := 0
		switch a = a.Unmap(); {
		case err != nil:
		case a == at.Addr():
			n = 3
		case !a.IsUnspecified():
		case a.Is4() == at.Addr().Is4():
			n = 2
		case a.Is6(): // [::] takes IPv4 as well, unless told not to
			n = 1
		}
		if n == 0 || n < rank {
			continue
		}
		if n > rank {
			best, rank = nil, n
		}
		best = append(best, l)
	}
	if len(best) == 0 {
		return Socket{}, false
	}
	if best[0].Process == "" && r.attribute != nil {
		r.attribute(best)
	}
	for _, l := range best[1:] {
		// The kernel gives each worker its own share of the clients, so one full
		// queue turns some away, whichever is listed first.
		if l.TxQueue > 0 && (best[0].TxQueue == 0 || l.RxQueue-l.TxQueue > best[0].RxQueue-best[0].TxQueue) {
			best[0].RxQueue, best[0].TxQueue = l.RxQueue, l.TxQueue
		}
		if l.PID != best[0].PID {
			best[0].PID, best[0].Process, best[0].Unit, best[0].cgroupPath = 0, "", "", ""
		}
	}
	return best[0], true
}

// wholeHost records a fault that no single process owns.
func (r *Report) wholeHost(title, remedy string) {
	r.Flags = append(r.Flags, title+" — "+remedy)
	r.hostWide = append(r.hostWide, Fault{Title: title, Remedy: remedy})
}

// localSynTarget reports whether most of these SYN_SENT sockets are aimed at
// this host itself, and at which of its addresses and ports (the commonest).
func (r *Report) localSynTarget(idx []int) (at netip.AddrPort, n int, ok bool) {
	if r.local == nil {
		return at, 0, false
	}
	total := 0
	byEnd := map[netip.AddrPort]int{}
	for _, i := range idx {
		s := r.Sockets[i]
		if s.State != "SYN_SENT" {
			continue
		}
		total++
		if r.local(s.RemoteAddr) {
			byEnd[localEnd(Socket{LocalAddr: s.RemoteAddr, LocalPort: s.RemotePort})]++
		}
	}
	for p, c := range byEnd {
		if c > n || (c == n && p.Compare(at) < 0) {
			at, n = p, c
		}
	}
	return at, n, total > 0 && 2*n > total
}

// localListenerReason says why a SYN to this host's own port goes unanswered.
// A port with no listener answers with a reset — that is "refused", never
// SYN_SENT — so there are only two explanations, and the queue tells them apart.
func (r *Report) localListenerReason(at netip.AddrPort) string {
	port := int(at.Port())
	if l, ok := r.listenerAt(at); ok {
		who := ":" + strconv.Itoa(port)
		if l.Process != "" {
			who = fmt.Sprintf("%s(%d) on :%d", l.Process, l.PID, port)
		}
		if l.TxQueue > 0 && l.RxQueue >= l.TxQueue {
			return fmt.Sprintf("the peer is this host: %s has a full accept queue (%d waiting, limit %d) and is "+
				"dropping new connections — it is not calling accept() fast enough; give it more workers or a "+
				"bigger backlog (net.core.somaxconn)", who, l.RxQueue, l.TxQueue)
		}
		return fmt.Sprintf("the peer is this host: %s is listening but not completing handshakes — a local "+
			"firewall rule (nft list ruleset) is dropping them, or its queue fills and drains in bursts", who)
	}
	return fmt.Sprintf("the peer is this host, and nothing here answers :%d — a closed port would refuse, so a local "+
		"firewall rule is dropping it (nft list ruleset), or the listener lives in another network namespace (a container)", port)
}

// shortReason is the part of a reason before its advice, for one-line flags.
func shortReason(s string) string {
	s = strings.TrimPrefix(s, "the peer is this host: ")
	s = strings.TrimPrefix(s, "the peer is this host, and ")
	if i := strings.Index(s, " — "); i > 0 {
		return s[:i]
	}
	return s
}
