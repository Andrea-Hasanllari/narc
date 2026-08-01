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
	"sort"
	"strings"
	"time"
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
	Flags      []string `json:"flags,omitempty"`  // per-socket anomalies
	Remedy     string   `json:"remedy,omitempty"` // copy-pasteable fix — NOT executed by narc

	// cgroupID is what the kernel reports over netlink; cgroupPath is that id
	// resolved against the cgroup tree. Both are unset on the /proc fallback
	// path, which has no cgroup information to offer.
	cgroupID   uint64
	cgroupPath string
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
	Flags       []string `json:"flags,omitempty"`
	Remedy      string   `json:"remedy,omitempty"`
}

// Report is one socket-inspector snapshot.
type Report struct {
	Host        string         `json:"host,omitempty"`
	CollectedAt time.Time      `json:"collected_at"`
	Sockets     []Socket       `json:"sockets,omitempty"`
	Pressure    []ProcPressure `json:"pressure,omitempty"` // flagged processes
	Flags       []string       `json:"flags,omitempty"`    // report-level red-flag summary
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
}

// DefaultOptions returns field-sane thresholds.
func DefaultOptions() Options {
	return Options{
		CloseWait: 10,
		TimeWait:  2000,
		SynSent:   20,
		SynRecv:   100,
		SocketHog: 200,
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
		return "systemctl --user restart " + unit
	}
	if strings.HasPrefix(cgroupPath, "/system.slice/") {
		return "systemctl restart " + unit
	}
	return ""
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

	for i := range r.Sockets {
		s := &r.Sockets[i]
		switch s.State {
		case "TIME_WAIT":
			timeWait++
		case "SYN_RECV", "NEW_SYN_RECV":
			synRecv++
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

	for pid, a := range byPID {
		p := ProcPressure{PID: pid, Process: a.proc, Total: a.total,
			CloseWait: a.closeWait, SynSent: a.synSent, Established: a.estab}

		if a.closeWait >= o.CloseWait {
			p.Flags = append(p.Flags, "close-wait-pileup")
			p.Remedy = "app is not close()ing sockets — restart it: " + restartAdvice(pid, a.unit, a.cgroup)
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
			p.Flags = append(p.Flags, "syn-sent-storm")
			if p.Remedy == "" {
				p.Remedy = fmt.Sprintf("%d half-open connects — peer unreachable/filtered: check route + firewall to the remote ports", a.synSent)
			}
			for _, i := range a.idx {
				if r.Sockets[i].State == "SYN_SENT" {
					r.Sockets[i].Flags = append(r.Sockets[i].Flags, "syn-sent")
				}
			}
			r.Flags = append(r.Flags, fmt.Sprintf("syn-sent storm: %s ×%d (path likely broken)",
				ownerLabel(a.proc, pid, a.unit), a.synSent))
		}
		if a.total >= o.SocketHog {
			p.Flags = append(p.Flags, "socket-hog")
			if p.Remedy == "" {
				p.Remedy = fmt.Sprintf("holding %d sockets — check for an fd/connection-pool leak; ulimit -n and lsof -p %d", a.total, pid)
			}
			r.Flags = append(r.Flags, fmt.Sprintf("socket hog: %s holds %d sockets",
				ownerLabel(a.proc, pid, a.unit), a.total))
		}
		if len(p.Flags) > 0 {
			r.Pressure = append(r.Pressure, p)
		}
	}

	if timeWait >= o.TimeWait {
		r.Flags = append(r.Flags, fmt.Sprintf("time-wait: %d sockets — ephemeral-port pressure; widen net.ipv4.ip_local_port_range or enable net.ipv4.tcp_tw_reuse", timeWait))
	}
	if synRecv >= o.SynRecv {
		r.Flags = append(r.Flags, fmt.Sprintf("syn-recv: %d half-open inbound — accept() backlog stall or SYN flood; check the listener + net.ipv4.tcp_max_syn_backlog", synRecv))
	}

	sort.Slice(r.Pressure, func(i, j int) bool { return r.Pressure[i].Total > r.Pressure[j].Total })
}
