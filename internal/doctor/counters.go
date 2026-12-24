package doctor

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// The kernel keeps running totals of the TCP faults that hurt most and show
// least: connections dropped because an application's accept queue was full,
// and segments sent twice because the first copy was lost. Since-boot totals
// say nothing about now — a laptop that spent an hour on bad hotel Wi-Fi last
// week carries that forever — so these checks read the counters twice and
// judge only what changed in between (F20).

// sampleWindow is how long the counters are watched. One second keeps doctor
// near its one-second run; the window is long enough to catch a queue that is
// overflowing now, which is the case that matters.
var sampleWindow = time.Second

// tcpCounters is the subset of /proc/net/snmp and /proc/net/netstat narc uses.
type tcpCounters struct {
	outSegs, retransSegs         uint64
	listenOverflows, listenDrops uint64
}

func readTCPCounters() (tcpCounters, error) {
	var c tcpCounters
	snmp, err := readProcTable(filepath.Join(procRoot, "net/snmp"))
	if err != nil {
		return c, err
	}
	c.outSegs = snmp["Tcp"]["OutSegs"]
	c.retransSegs = snmp["Tcp"]["RetransSegs"]
	if ns, err := readProcTable(filepath.Join(procRoot, "net/netstat")); err == nil {
		c.listenOverflows = ns["TcpExt"]["ListenOverflows"]
		c.listenDrops = ns["TcpExt"]["ListenDrops"]
	}
	return c, nil
}

// readProcTable parses the header/value line pairs of /proc/net/snmp and
// /proc/net/netstat:
//
//	Tcp: RtoAlgorithm RtoMin ... OutSegs RetransSegs
//	Tcp: 1 200 ... 52328 138
func readProcTable(path string) (map[string]map[string]uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]map[string]uint64{}
	var header []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		if header == nil || header[0] != fields[0] {
			header = fields
			continue
		}
		prefix := strings.TrimSuffix(fields[0], ":")
		m := map[string]uint64{}
		for i := 1; i < len(fields) && i < len(header); i++ {
			// MaxConn is -1 on Linux; anything that doesn't fit is skipped.
			if v, err := strconv.ParseUint(fields[i], 10, 64); err == nil {
				m[header[i]] = v
			}
		}
		out[prefix] = m
		header = nil
	}
	return out, sc.Err()
}

// checkTCPCounters samples the counters across the window and judges both the
// listen queues and the retransmit rate from the one pair of readings.
func checkTCPCounters(ctx context.Context, r *Report, _ Options) {
	if procRoot == "" {
		r.skip("TCP counters: read from /proc/net, which only Linux has")
		return
	}
	before, err := readTCPCounters()
	if err != nil {
		r.skip("TCP counters: %v", err)
		return
	}
	select {
	case <-ctx.Done():
		r.skip("TCP counters: out of time before the second sample")
		return
	case <-time.After(sampleWindow):
	}
	after, err := readTCPCounters()
	if err != nil {
		r.skip("TCP counters: %v", err)
		return
	}
	judgeListenQueue(ctx, r, before, after)
	judgeRetransmits(r, before, after)
}

func delta(a, b uint64) uint64 {
	if b < a {
		return 0 // a counter that went backwards was reset; it proves nothing
	}
	return b - a
}

// judgeListenQueue: an overflow is a connection the kernel dropped because the
// application was not calling accept() fast enough. Nothing is refused: the
// SYN (or the handshake's last ACK) is discarded, so the client retries and
// then times out — a reset only with net.ipv4.tcp_abort_on_overflow=1. The
// application's logs see nothing at all, because the connection never
// reached it.
func judgeListenQueue(ctx context.Context, r *Report, before, after tcpCounters) {
	over := delta(before.listenOverflows, after.listenOverflows)
	drops := delta(before.listenDrops, after.listenDrops)
	lost := over
	if drops > lost {
		lost = drops // ListenDrops includes overflows and SYNs dropped for other reasons
	}
	if lost == 0 {
		if after.listenOverflows > 0 {
			r.ok("no listen-queue overflows in a %s sample (%d since boot)", sampleWindow, after.listenOverflows)
		} else {
			r.ok("no listen-queue overflows")
		}
		return
	}
	who, remedy := fullListeners(ctx)
	title := fmt.Sprintf("%s dropped at a full listen queue in %s", words.Count(int(lost), "connection"), sampleWindow)
	if who != "" {
		title = fmt.Sprintf("%s is dropping connections: %d at a full listen queue in %s", who, lost, sampleWindow)
	}
	if remedy == "" {
		remedy = "find the listener that is not keeping up (narc conns --all | grep LISTEN: a backlog at its limit), " +
			"then raise its backlog and net.core.somaxconn, or give it more workers"
	}
	r.add(NewFinding(Warning, "sockets", title, remedy).
		WithDetail("ListenOverflows +%d, ListenDrops +%d (since boot %d / %d)",
			over, drops, after.listenOverflows, after.listenDrops))
}

// fullListeners names the listening sockets whose accept backlog is at its
// limit right now: for a LISTEN socket the kernel reports the current backlog
// as rx_queue and the configured maximum as tx_queue.
func fullListeners(ctx context.Context) (who, remedy string) {
	o := conns.DefaultOptions()
	o.IncludeListen, o.OneLook = true, true
	c, err := conns.Local(o)
	if err != nil {
		return "", ""
	}
	defer c.Close()
	rep, err := c.Collect(ctx)
	if err != nil {
		return "", ""
	}
	type full struct {
		name          string
		port          int
		queued, limit int
	}
	var hit []full
	for _, s := range rep.Sockets {
		if s.State != "LISTEN" || s.TxQueue <= 0 || s.RxQueue < s.TxQueue {
			continue
		}
		name := s.Process
		if name == "" {
			name = "a listener"
		}
		if s.PID > 0 {
			name = fmt.Sprintf("%s(%d)", name, s.PID)
		}
		hit = append(hit, full{name, s.LocalPort, s.RxQueue, s.TxQueue})
	}
	if len(hit) == 0 {
		return "", ""
	}
	sort.Slice(hit, func(i, j int) bool { return hit[i].port < hit[j].port })
	h := hit[0]
	who = fmt.Sprintf("%s on :%d", h.name, h.port)
	remedy = fmt.Sprintf("its accept queue is full (%d waiting, limit %d): it is not calling accept() fast enough — "+
		"give it more workers, or raise its listen backlog and net.core.somaxconn (sysctl -w net.core.somaxconn=4096)",
		h.queued, h.limit)
	return who, remedy
}

// A rate is stated only on enough evidence: at least minRetrans retransmits in
// at least minSegs segments. A floor on segments alone would be wrong in the
// worst case — a path losing 15% of its packets makes TCP back off until it
// sends a few dozen segments a second, and a 500-segment floor hid exactly
// that path when it was staged. Five resends is not one unlucky packet.
const (
	minRetrans = 5
	minSegs    = 50
)

// judgeRetransmits: TCP resends what was lost, so a lossy path shows up here
// long before anything fails outright — as slowness everyone blames on the
// server.
func judgeRetransmits(r *Report, before, after tcpCounters) {
	out := delta(before.outSegs, after.outSegs)
	re := delta(before.retransSegs, after.retransSegs)
	boot := ratio(after.retransSegs, after.outSegs)
	if out < minSegs || (re < minRetrans && ratio(re, out) >= 2) {
		r.ok("retransmits: too little TCP traffic in a %s sample to judge (%d segments, %d resent); %.1f%% since boot",
			sampleWindow, out, re, boot)
		return
	}
	pct := ratio(re, out)
	switch {
	case pct >= 10:
		r.add(NewFinding(Critical, "route",
			fmt.Sprintf("%.0f%% of TCP segments are being retransmitted — the path is losing packets", pct),
			"find where: narc path <a host you talk to> shows per-hop loss; on Wi-Fi, check the signal first").
			WithDetail("%d of %d segments in %s (%.1f%% since boot)", re, out, sampleWindow, boot))
	case pct >= 2:
		r.add(NewFinding(Warning, "route",
			fmt.Sprintf("%.1f%% of TCP segments retransmitted — the path is lossy", pct),
			"expect slowness that looks like the server: narc path <a host you talk to> shows where the loss is").
			WithDetail("%d of %d segments in %s (%.1f%% since boot)", re, out, sampleWindow, boot))
	default:
		r.ok("TCP retransmits %.1f%% (%d of %d segments in %s)", pct, re, out, sampleWindow)
	}
}

func ratio(a, b uint64) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}

// checkConntrack: on a host doing NAT or running a stateful firewall, every
// connection holds a conntrack entry, and when the table is full the kernel
// drops new connections outright ("nf_conntrack: table full, dropping packet"
// in a log nobody is reading). Existing connections keep working, which is
// what makes it so confusing.
func checkConntrack(_ context.Context, r *Report, _ Options) {
	if procRoot == "" {
		return // netfilter is Linux's; there is no table to fill
	}
	count, err1 := readUint(filepath.Join(procRoot, "sys/net/netfilter/nf_conntrack_count"))
	limit, err2 := readUint(filepath.Join(procRoot, "sys/net/netfilter/nf_conntrack_max"))
	if err1 != nil || err2 != nil || limit == 0 {
		if os.IsNotExist(err1) {
			return // conntrack is not loaded: nothing here can fill up
		}
		if err1 != nil {
			r.skip("conntrack: %v", err1)
		} else if err2 != nil {
			r.skip("conntrack: %v", err2)
		}
		return
	}
	pct := ratio(count, limit)
	raise := fmt.Sprintf("sysctl -w net.netfilter.nf_conntrack_max=%d", limit*2)
	switch {
	case count >= limit:
		r.add(NewFinding(Critical, "route",
			fmt.Sprintf("conntrack table is %.0f%% full (%d of %d) — new connections are being dropped", pct, count, limit),
			"raise the limit now: "+raise+" — then find what is opening so many: narc conns"))
	case pct >= 80:
		r.add(NewFinding(Warning, "route",
			fmt.Sprintf("conntrack table is %.0f%% full (%d of %d)", pct, count, limit),
			"once it is full, new connections are dropped without a word: "+raise+", and see who is opening them: narc conns"))
	default:
		r.ok("conntrack %.0f%% full (%d of %d)", pct, count, limit)
	}
}

func readUint(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}
