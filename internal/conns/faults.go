package conns

import (
	"fmt"
	"slices"

	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// Fault is one thing wrong with this host's sockets, already judged. The exit
// status of `narc conns` and the findings of `narc doctor` are both made from
// it, so the two can't disagree about how bad something is.
type Fault struct {
	Broken bool // broken now, and it does not recover by itself; else a warning
	Title  string
	Detail string
	Remedy string
}

// manyDead is how many half-open connections to one peer mean that the peer
// itself is gone. One is a connection the application does not know is broken.
const manyDead = 3

// Faults lists what is wrong: peers that are gone, processes, then the host.
func (r *Report) Faults() []Fault {
	dead := map[string]int{}
	for _, s := range r.Sockets {
		if slices.Contains(s.Flags, "dead-peer") {
			dead[s.RemoteAddr]++
		}
	}
	var out []Fault
	for peer, n := range dead {
		out = append(out, Fault{
			Broken: n >= manyDead,
			Title: fmt.Sprintf("%s to %s %s half-open — ESTABLISHED here, no answer there",
				words.Count(n, "connection"), peer, words.Noun(n, "is", "are")),
			Detail: "they look healthy to the application and to ss, and hold a connection-pool slot " +
				"until the kernel gives up — which can be 15 minutes or never",
			Remedy: "the peer stopped answering data or keepalive probes. Restart the client holding them, " +
				"or shorten detection: SO_KEEPALIVE on the socket, or net.ipv4.tcp_keepalive_time",
		})
	}
	slices.SortFunc(out, func(a, b Fault) int {
		if a.Title < b.Title {
			return -1
		}
		return 1
	})
	for _, p := range r.Pressure {
		for _, flag := range p.Flags {
			f := Fault{Remedy: p.remedies[flag]}
			if f.Remedy == "" {
				f.Remedy = p.Remedy
			}
			switch flag {
			case "close-wait-pileup":
				// An app that stops close()ing sockets climbs until it runs out
				// of file descriptors.
				f.Broken = true
				f.Title = fmt.Sprintf("%s(%d) is leaking sockets — %d in CLOSE_WAIT", p.Process, p.PID, p.CloseWait)
			case "syn-sent-storm":
				f.Broken = true
				f.Title = fmt.Sprintf("%s(%d) can't reach its peer — %d connections stuck in SYN_SENT",
					p.Process, p.PID, p.SynSent)
			case "syn-sent-local":
				// The far end is this host, so nothing on the network is at
				// fault; the remedy names the listener and why it drops.
				f.Broken = true
				f.Title = fmt.Sprintf("%s(%d) can't connect to this host's own :%d — %d connections stuck in SYN_SENT",
					p.Process, p.PID, p.LocalPort, p.SynSent)
			case "socket-hog":
				f.Title = fmt.Sprintf("%s(%d) holds %d sockets", p.Process, p.PID, p.Total)
			default:
				f.Title = fmt.Sprintf("%s(%d): %s", p.Process, p.PID, flag)
			}
			out = append(out, f)
		}
	}
	return append(out, r.hostWide...)
}
