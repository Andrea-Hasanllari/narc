//go:build linux

package path

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// Everything here runs on one unprivileged ICMP socket —
// socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP), the "ping socket" Linux gates on
// net.ipv4.ping_group_range rather than on CAP_NET_RAW. No root required, which
// matters because `narc path` is most useful from whatever machine is having the
// problem, not from one you happen to have sudo on.
//
// The non-obvious part, and the thing that cost an experiment to learn: a TTL
// walk does **not** work through the socket's normal receive path. ICMP
// time-exceeded replies are errors, so the kernel puts them on the socket's
// *error queue*; a plain recvfrom just times out at every intermediate hop and
// the whole path looks silent. IP_RECVERR + recvmsg(MSG_ERRQUEUE) is what makes
// it work, and it delivers the offending hop's address in a SO_EE_OFFENDER
// sockaddr — plus, for a "fragmentation needed", the next-hop MTU in ee_info.
// That single field is what separates a working small MTU from a blackhole.

// IPv6 is the same mechanism with different numbers: an ICMPv6 ping socket
// (gated by the same net.ipv4.ping_group_range), IPV6_RECVERR, a hop limit
// instead of a TTL, and "packet too big" (ICMPv6 type 2) instead of "fragmentation
// needed". The one difference that matters for the verdict: IPv6 routers never
// fragment, so on a v6 path *every* undersized link must send packet-too-big,
// and a missing one is a blackhole with no other explanation.

// The overhead between an echo payload and the IP packet on the wire, which is
// what an MTU is measured in.
const (
	icmpHeaderLen = 8
	ip4Overhead   = 20 + icmpHeaderLen
	ip6Overhead   = 40 + icmpHeaderLen

	// maxIPPacket is the largest value the IPv4 total-length field can hold.
	// Nothing above it can be sent regardless of what the interface claims. IPv6
	// can express a little more (the payload-length field excludes the header),
	// but no interface narc will meet carries it, so one cap serves both.
	maxIPPacket = 65535

	// The floors: RFC 791 guarantees 576 for IPv4, RFC 8200 guarantees 1280 for
	// IPv6. Nothing below them is a path anyone can use, so a target that won't
	// answer at the floor isn't answering at all.
	ip4Floor = 576
	ip6Floor = 1280

	// Linux's IPV6_RECVERR control message type and the ICMPv6 origin; x/sys
	// names the first but not the second.
	soEEOriginICMP6 = 3
)

// probeResult separates the four outcomes a size can have. The last two are the
// ones that matter, and conflating either with probeLost manufactures blackholes
// out of purely local facts:
//
//   - probeTooBig is EMSGSIZE — the kernel saying "that exceeds the MTU I would
//     use". It is a real upper bound, but it is *local knowledge*, so the packet
//     never reached the path and proves nothing about it. Notably it is also the
//     opposite of a blackhole: the kernel knew.
//   - probeUnsendable is any other refusal (ENOBUFS from a driver queue, EPERM).
//     narc simply could not test that size, which is neither "fine" nor "lost".
type probeResult int

const (
	probeReplied    probeResult = iota // it got there and back
	probeLost                          // sent, nothing came back — the path ate it
	probeTooBig                        // EMSGSIZE: larger than the MTU this kernel would use
	probeUnsendable                    // refused locally for some other reason
)

// Support reports whether this build can walk a path here.
func Support() (bool, string) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	if err != nil {
		return false, fmt.Sprintf("unprivileged ICMP socket unavailable (%v) — "+
			"allow it with sysctl -w net.ipv4.ping_group_range='0 2147483647', or run as root", err)
	}
	unix.Close(fd)
	if fd6, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, unix.IPPROTO_ICMPV6); err == nil {
		unix.Close(fd6)
		return true, "unprivileged ICMP and ICMPv6 sockets (net.ipv4.ping_group_range)"
	}
	return true, "unprivileged ICMP socket (net.ipv4.ping_group_range); no ICMPv6 socket, so IPv6 paths can't be walked"
}

// prober owns one ICMP or ICMPv6 socket for the duration of a walk.
type prober struct {
	fd       int
	v6       bool
	sa       unix.Sockaddr
	dst      net.IP
	id       int
	overhead int // IP + ICMP header bytes on top of the echo payload
}

func newProber(ip string) (*prober, error) {
	dst := net.ParseIP(ip)
	if dst == nil {
		return nil, fmt.Errorf("%s is not an IP address", ip)
	}
	p := &prober{id: os.Getpid() & 0xffff}
	var (
		fam, proto, lvl, recverr int
		what                     = "ICMP"
	)
	if d4 := dst.To4(); d4 != nil {
		sa := &unix.SockaddrInet4{}
		copy(sa.Addr[:], d4)
		p.sa, p.dst, p.overhead = sa, d4, ip4Overhead
		fam, proto, lvl, recverr = unix.AF_INET, unix.IPPROTO_ICMP, unix.IPPROTO_IP, unix.IP_RECVERR
	} else {
		sa := &unix.SockaddrInet6{}
		copy(sa.Addr[:], dst.To16())
		p.sa, p.dst, p.overhead, p.v6 = sa, dst.To16(), ip6Overhead, true
		fam, proto, lvl, recverr = unix.AF_INET6, unix.IPPROTO_ICMPV6, unix.IPPROTO_IPV6, unix.IPV6_RECVERR
		what = "ICMPv6"
	}
	fd, err := unix.Socket(fam, unix.SOCK_DGRAM, proto)
	if err != nil {
		return nil, fmt.Errorf("unprivileged %s socket: %w "+
			"(allow it with sysctl -w net.ipv4.ping_group_range='0 2147483647', or run as root)", what, err)
	}
	p.fd = fd
	// Without this the whole walk is silent: time-exceeded lands on the error
	// queue, and nothing on the normal receive path ever arrives.
	if err := unix.SetsockoptInt(fd, lvl, recverr, 1); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("%s RECVERR: %w", what, err)
	}
	// Connecting is what makes IP_MTU meaningful: the kernel tracks a path MTU
	// per destination, and an unconnected socket has no destination to track.
	if err := unix.Connect(fd, p.sa); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("connect %s: %w", ip, err)
	}
	return p, nil
}

func (p *prober) close() { unix.Close(p.fd) }

func (p *prober) setTTL(ttl int) error {
	if p.v6 {
		return unix.SetsockoptInt(p.fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
	}
	return unix.SetsockoptInt(p.fd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
}

func (p *prober) setTimeout(d time.Duration) {
	tv := unix.NsecToTimeval(int64(d))
	_ = unix.SetsockoptTimeval(p.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
}

// floor is the smallest MTU the family guarantees.
func (p *prober) floor() int {
	if p.v6 {
		return ip6Floor
	}
	return ip4Floor
}

func (p *prober) send(seq, payload int) error {
	var typ icmp.Type = ipv4.ICMPTypeEcho
	if p.v6 {
		// The kernel fills in the checksum for an ICMPv6 ping socket; Marshal
		// leaves it zero without a pseudo-header, which is what it expects.
		typ = ipv6.ICMPTypeEchoRequest
	}
	m := icmp.Message{
		Type: typ,
		Code: 0,
		Body: &icmp.Echo{ID: p.id, Seq: seq, Data: make([]byte, payload)},
	}
	b, err := m.Marshal(nil)
	if err != nil {
		return err
	}
	return unix.Sendto(p.fd, b, 0, p.sa)
}

// reply is what came back for one probe, from either queue.
type reply struct {
	echoed  bool // an echo reply: the destination itself answered
	hop     net.IP
	icmpTyp int // ICMP type from the error queue (11 time-exceeded, 3 unreachable)
	code    int
	info    uint32    // for frag-needed or packet-too-big: the next-hop MTU
	v6      bool      // icmpTyp and code are ICMPv6 numbers
	late    int       // sequence number of a stale echo reply seen while waiting, or 0
	lateAt  time.Time // when it arrived
	got     bool
}

// recv waits up to timeout for the echo reply to probe seq, or an ICMP error.
//
// An echo reply for a *different* sequence number is a late answer to an
// earlier probe, and must not be credited to this one: in a walk that put the
// destination one hop too far out (the reply to hop 2 arrived while hop 3 was
// waiting — neighbour discovery on a cold path takes that long), and in the MTU
// search a late reply to a small probe would "pass" a larger one and hide the
// very blackhole being looked for. It is recorded in late instead, because in a
// walk it is still evidence: the destination was within that many hops.
func (p *prober) recv(seq int, timeout time.Duration) reply {
	return p.recvAny(seq, seq, timeout)
}

// recvAny is recv for a probe that was sent more than once, as first to last.
func (p *prober) recvAny(first, last int, timeout time.Duration) reply {
	proto, want := 1, icmp.Type(ipv4.ICMPTypeEchoReply)
	if p.v6 {
		proto, want = 58, ipv6.ICMPTypeEchoReply
	}
	deadline := time.Now().Add(timeout)
	late, lateAt := 0, time.Time{}
	buf := make([]byte, 2048)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return reply{late: late, lateAt: lateAt}
		}
		p.setTimeout(left)
		n, _, err := unix.Recvfrom(p.fd, buf, 0)
		if errors.Is(err, unix.EINTR) {
			// A signal, such as the terminal being resized. It says nothing
			// about the packet, and used to count as a lost one (F110).
			continue
		}
		if err != nil {
			r := p.recvErr()
			r.late, r.lateAt = late, lateAt
			return r
		}
		m, perr := icmp.ParseMessage(proto, buf[:n])
		if perr != nil || m.Type != want {
			continue
		}
		e, ok := m.Body.(*icmp.Echo)
		if !ok {
			continue
		}
		if e.Seq >= first && e.Seq <= last {
			return reply{echoed: true, hop: p.dst, got: true, late: late, lateAt: lateAt}
		}
		if late == 0 {
			late, lateAt = e.Seq, time.Now()
		}
	}
}

// recvErr pulls one message off the error queue and decodes the kernel's
// struct sock_extended_err, which is followed by the offending hop's address.
//
//	struct sock_extended_err {
//	    __u32 ee_errno;  __u8 ee_origin; __u8 ee_type;
//	    __u8  ee_code;   __u8 ee_pad;    __u32 ee_info;  __u32 ee_data;
//	};  // 16 bytes, then SO_EE_OFFENDER: struct sockaddr_in or sockaddr_in6
func (p *prober) recvErr() reply {
	buf := make([]byte, 2048)
	oob := make([]byte, 1024)
	_, oobn, _, _, err := unix.Recvmsg(p.fd, buf, oob, unix.MSG_ERRQUEUE)
	if err != nil {
		return reply{}
	}
	scms, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return reply{}
	}
	for _, scm := range scms {
		v4 := scm.Header.Level == unix.IPPROTO_IP && scm.Header.Type == unix.IP_RECVERR
		v6 := scm.Header.Level == unix.IPPROTO_IPV6 && scm.Header.Type == unix.IPV6_RECVERR
		if !v4 && !v6 {
			continue
		}
		d := scm.Data
		if len(d) < 16 {
			continue
		}
		r := reply{
			got:     true,
			icmpTyp: int(d[5]),
			code:    int(d[6]),
			info:    binary.LittleEndian.Uint32(d[8:12]),
			v6:      d[4] == soEEOriginICMP6,
		}
		// SO_EE_OFFENDER — the router that sent the ICMP error. sockaddr_in6 is
		// family, port, flowinfo, then the 16-byte address.
		if len(d) >= 18 {
			switch fam := binary.LittleEndian.Uint16(d[16:18]); {
			case fam == unix.AF_INET && len(d) >= 24:
				r.hop = net.IPv4(d[20], d[21], d[22], d[23])
			case fam == unix.AF_INET6 && len(d) >= 40:
				r.hop = net.IP(append([]byte(nil), d[24:40]...))
			}
		}
		return r
	}
	return reply{}
}

// drainErrors clears anything left on the error queue between probes, so a late
// reply from a previous TTL can't be attributed to the current one.
func (p *prober) drainErrors() {
	for i := 0; i < 8; i++ {
		buf := make([]byte, 64)
		oob := make([]byte, 256)
		if _, _, _, _, err := unix.Recvmsg(p.fd, buf, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT); err != nil {
			return
		}
	}
}

// Trace walks TTLs outward until the destination answers or the path goes quiet.
//
// Sequential rather than parallel: probes are correlated by *when* they were
// sent, and a live hop answers in milliseconds, so the only cost is timeouts on
// silent hops — which MaxSilent bounds. Parallelising would mean matching each
// error-queue message back to a TTL through the quoted original packet, for a
// saving that only materialises on paths that are already broken.
func Trace(ctx context.Context, ip string, opts Options) ([]Hop, error) {
	p, err := newProber(ip)
	if err != nil {
		return nil, err
	}
	defer p.close()

	var (
		hops []Hop
		sent []time.Time // when each TTL's probe left, to time a late reply
	)
	silent := 0
	for ttl := 1; ttl <= opts.MaxHops; ttl++ {
		select {
		case <-ctx.Done():
			return hops, ctx.Err()
		default:
		}

		p.drainErrors()
		if err := p.setTTL(ttl); err != nil {
			return hops, fmt.Errorf("set TTL %d: %w", ttl, err)
		}
		start := time.Now()
		if err := p.send(ttl, 16); err != nil {
			return hops, fmt.Errorf("send at TTL %d: %w", ttl, err)
		}
		sent = append(sent, start)
		r := p.recv(ttl, opts.ProbeTimeout)
		rtt := time.Since(start)

		// A late echo reply to an earlier TTL: the destination was that close,
		// and the rows since were waiting on a reply already in flight.
		if r.late >= 1 && r.late < ttl {
			k := r.late
			if k-1 <= len(hops) {
				hops = append(hops[:k-1], Hop{TTL: k, IP: ip, Dest: true, RTT: r.lateAt.Sub(sent[k-1])})
				return hops, nil
			}
		}

		h := Hop{TTL: ttl, RTT: rtt}
		switch {
		case !r.got:
			h.Silent = true
			silent++
		case r.echoed:
			h.IP, h.Dest, silent = ip, true, 0
		default:
			silent = 0
			if r.hop != nil {
				h.IP = r.hop.String()
			}
			// "Destination unreachable" (type 3, or 1 in ICMPv6) — the path has
			// an opinion and it is a rejection, not a transit hop.
			if text, ok := r.unreachable(); ok {
				h.Unreach = text
				h.Dest = r.hop != nil && r.hop.Equal(p.dst)
			}
		}
		hops = append(hops, h)

		if h.Dest || h.Unreach != "" {
			return hops, nil
		}
		if silent >= opts.MaxSilent {
			// Trim the trailing run of silence: it says nothing except that we
			// stopped, and printing four blank rows implies more than it should.
			return hops[:len(hops)-silent], nil
		}
	}
	return hops, nil
}

// unreachable reports whether the reply is a "destination unreachable", and
// says which kind.
func (r reply) unreachable() (string, bool) {
	if r.v6 {
		if r.icmpTyp != 1 {
			return "", false
		}
		return unreach6Text(r.code), true
	}
	if r.icmpTyp != 3 {
		return "", false
	}
	return unreachText(r.code), true
}

// tooBig reports whether the reply is a hop saying the packet exceeds its
// next-hop MTU: "fragmentation needed" in ICMP, "packet too big" in ICMPv6.
func (r reply) tooBig() bool {
	if r.v6 {
		return r.icmpTyp == 2
	}
	return r.icmpTyp == 3 && r.code == 4
}

// unreach6Text names an ICMPv6 destination-unreachable code (RFC 4443 §3.1).
func unreach6Text(code int) string {
	switch code {
	case 0:
		return "no route to destination"
	case 1, 5, 6:
		return "administratively prohibited"
	case 2:
		return "beyond scope of source address"
	case 3:
		return "address unreachable"
	case 4:
		return "port unreachable"
	default:
		return fmt.Sprintf("unreachable (code %d)", code)
	}
}

func unreachText(code int) string {
	switch code {
	case 0:
		return "network unreachable"
	case 1:
		return "host unreachable"
	case 2:
		return "protocol unreachable"
	case 3:
		return "port unreachable"
	case 4:
		return "fragmentation needed"
	case 9, 10, 13:
		return "administratively prohibited"
	default:
		return fmt.Sprintf("unreachable (code %d)", code)
	}
}

const (
	triesPerSize  = 3 // packets for one size before it counts as lost
	confirmations = 2 // more failures at the final size before "blackhole"
	maxRounds     = 3 // searches restarted by a size that passed after all
)

// ProbeMTU finds the largest packet the path will actually carry.
//
// IP_PMTUDISC_PROBE is the key: it sets DF *and* tells the kernel to ignore its
// cached path MTU, so narc can send right up to the interface MTU instead of
// being refused locally at whatever the kernel last learned. Without it a
// previously-discovered small MTU makes every larger probe fail with EMSGSIZE
// and narc would "measure" the cache rather than the path.
func ProbeMTU(ctx context.Context, ip string, opts Options) (MTU, error) {
	m := MTU{Family: "IPv4"}
	p, err := newProber(ip)
	if err != nil {
		return m, err
	}
	defer p.close()
	if p.v6 {
		m.Family = "IPv6"
	}

	m.Interface = outgoingMTU(ip)
	if m.Interface <= 0 {
		m.Interface = 1500
	}
	// The ceiling narc can actually probe to is bounded by the IPv4 total-length
	// field, not just by the interface. Loopback advertises a 65536 MTU, which is
	// one byte past what an IP packet can express — and probing past it made the
	// kernel refuse the send locally, which the search then read as "the path
	// dropped it". Every loopback target came back a blackhole.
	m.Ceiling = m.Interface
	if m.Ceiling > maxIPPacket {
		m.Ceiling = maxIPPacket
	}
	if p.v6 {
		if k, err := unix.GetsockoptInt(p.fd, unix.IPPROTO_IPV6, unix.IPV6_MTU); err == nil {
			m.Kernel = k
		}
		// IPv6 has no DF bit: the sender fragments or nobody does. DONTFRAG
		// stops this kernel fragmenting the probe itself, which would otherwise
		// "pass" any size by sending it in pieces.
		if err := unix.SetsockoptInt(p.fd, unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1); err != nil {
			return m, fmt.Errorf("IPV6_DONTFRAG: %w", err)
		}
		if err := unix.SetsockoptInt(p.fd, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE); err != nil {
			return m, fmt.Errorf("IPV6_MTU_DISCOVER=PROBE: %w", err)
		}
	} else {
		if k, err := unix.GetsockoptInt(p.fd, unix.IPPROTO_IP, unix.IP_MTU); err == nil {
			m.Kernel = k
		}
		if err := unix.SetsockoptInt(p.fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE); err != nil {
			return m, fmt.Errorf("IP_MTU_DISCOVER=PROBE: %w", err)
		}
	}
	_ = p.setTTL(64)

	floor := p.floor()
	seq := 1000
	send := func(size int) (probeResult, uint32) {
		payload := size - p.overhead
		if payload < 0 {
			return probeUnsendable, 0
		}
		p.drainErrors()
		// One lost packet is not a size the path refuses: at 5 % loss a single
		// try per size made a blackhole of a good path in 2 of 60 runs. So each
		// size gets three packets within the one timeout, and any answer counts.
		// The second goes out only if the first is late.
		first := seq + 1
		for try := range triesPerSize {
			seq++
			if err := p.send(seq, payload); err != nil {
				if try > 0 {
					continue
				}
				if errors.Is(err, unix.EMSGSIZE) {
					return probeTooBig, 0
				}
				return probeUnsendable, 0
			}
			wait := opts.ProbeTimeout / (triesPerSize + 1)
			if try == triesPerSize-1 {
				wait = opts.ProbeTimeout - (triesPerSize-1)*wait
			}
			r := p.recvAny(first, seq, wait)
			if r.echoed {
				return probeReplied, 0
			}
			if r.got && r.tooBig() {
				return probeLost, r.info // a hop told us the next-hop MTU
			}
		}
		return probeLost, 0
	}

	// Walk the ceiling down to something this kernel will actually emit. Loopback
	// advertises a 65536 MTU — one byte more than an IP packet can express — and
	// probing above that made every send fail, which the search read as loss and
	// reported as a blackhole on every loopback target.
	//
	// Only EMSGSIZE lowers the ceiling. Any other refusal means narc could not
	// test that size at all, which is recorded rather than interpreted: silence
	// narc caused itself is not evidence about the network.
	for m.Ceiling > floor {
		res, _ := send(m.Ceiling)
		if res == probeTooBig {
			m.Ceiling = m.Ceiling/2 + floor/2
			continue
		}
		if res == probeUnsendable {
			m.Untestable = m.Ceiling
			m.Ceiling = m.Ceiling/2 + floor/2
			continue
		}
		break
	}

	// Does the target answer ICMP echo at all? Without that there is nothing to
	// measure, and reporting a blackhole would be flatly wrong.
	asked := time.Now()
	if res, _ := send(floor); res != probeReplied {
		asked = time.Now()
		if res2, _ := send(floor); res2 != probeReplied {
			return m, ErrNoEcho
		}
	}
	took := time.Since(asked)
	// The first answer may include the time to find the neighbour. Taken for the
	// round trip, that made every later wait the longest one (F174).
	asked = time.Now()
	if res, _ := send(floor); res == probeReplied {
		took = min(took, time.Since(asked))
	}
	opts.ProbeTimeout = lostAfter(took, opts.ProbeTimeout)

	// If the ceiling itself gets through there is nothing to search for.
	if res, sig := send(m.Ceiling); res == probeReplied {
		m.Probed, m.Measured = true, m.Ceiling
		return classifyMTU(m), nil
	} else {
		m.signal(sig)
	}

	return searchMTU(ctx, m, floor, send)
}

// lostAfter is how long one size may stay unanswered, given how long an answer
// took. A blackhole is found by waiting for packets that never come, and at the
// full wait for each that took 7 s on a path that answers in 0.1 ms: most of the
// time that `why` has. Ten round trips, and 200 ms for a host that is busy;
// reasoned, not measured.
func lostAfter(rtt, most time.Duration) time.Duration {
	return min(max(10*rtt, 200*time.Millisecond), most)
}

// searchMTU finds the largest size send gets an answer for, between floor, which
// got one, and m.Ceiling, which did not.
func searchMTU(ctx context.Context, m MTU, floor int, send func(size int) (probeResult, uint32)) (MTU, error) {
	// Binary search the largest size that survives. ~10 probes for a 1500-byte
	// ceiling, and each one that succeeds costs only an RTT.
	lo, hi := floor, m.Ceiling-1
	for round := 0; ; round++ {
		for lo < hi {
			if err := ctx.Err(); err != nil {
				return m, err // half a search is no measurement
			}
			mid := (lo + hi + 1) / 2
			res, sig := send(mid)
			m.signal(sig)
			switch res {
			case probeReplied:
				lo = mid
			case probeUnsendable:
				// Not evidence either way. Record it and keep the search below.
				if m.Untestable == 0 || mid < m.Untestable {
					m.Untestable = mid
				}
				hi = mid - 1
			default:
				hi = mid - 1
			}
		}
		if lo >= m.Ceiling || m.explained(lo) || m.Untestable != 0 {
			break // nothing left to call a blackhole
		}
		// Before that word: the next size up must fail again, and again.
		passed := false
		for range confirmations {
			if err := ctx.Err(); err != nil {
				return m, err
			}
			res, sig := send(lo + 1)
			if m.signal(sig); m.explained(lo) {
				break
			}
			if passed = res == probeReplied; passed {
				break
			}
		}
		if !passed {
			break
		}
		if round == maxRounds {
			return m, ErrLossy
		}
		// It was loss that stopped the search there. Go on from what passed.
		lo, hi = lo+1, m.Ceiling
	}
	m.Probed, m.Measured = true, lo
	return classifyMTU(m), nil
}

// outgoingMTU finds the MTU of the interface the kernel would use to reach ip,
// by matching the address the route picks against the configured interfaces.
func outgoingMTU(ip string) int {
	// A UDP "connect" performs a route lookup without sending anything, which is
	// the cheapest way to ask the kernel which local address it would use.
	c, err := net.Dial("udp", net.JoinHostPort(ip, "9"))
	if err != nil {
		return 0
	}
	defer c.Close()
	local, _, err := net.SplitHostPort(c.LocalAddr().String())
	if err != nil {
		return 0
	}
	if i := strings.IndexByte(local, '%'); i >= 0 {
		local = local[:i] // a link-local source carries its zone; Addrs() does not
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0
	}
	for _, ifi := range ifaces {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if ok && n.IP.String() == local {
				return ifi.MTU
			}
		}
	}
	return 0
}

// systemResolvers reads nameservers from /etc/resolv.conf.
func systemResolvers() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "nameserver" {
			out = append(out, fields[1])
		}
	}
	return out
}
