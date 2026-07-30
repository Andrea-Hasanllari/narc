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

// ipHeaderLen + icmpHeaderLen is the overhead between an echo payload and the
// IP packet on the wire, which is what an MTU is measured in.
const (
	ipHeaderLen   = 20
	icmpHeaderLen = 8
	probeOverhead = ipHeaderLen + icmpHeaderLen

	// maxIPPacket is the largest value the IPv4 total-length field can hold.
	// Nothing above it can be sent regardless of what the interface claims.
	maxIPPacket = 65535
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
	return true, "unprivileged ICMP socket (net.ipv4.ping_group_range)"
}

// prober owns one ICMP socket for the duration of a walk.
type prober struct {
	fd  int
	sa  *unix.SockaddrInet4
	dst net.IP
	id  int
}

func newProber(ip string) (*prober, error) {
	dst := net.ParseIP(ip)
	if dst == nil || dst.To4() == nil {
		// IPv6 would need ICMPv6 and a second code path; say so rather than
		// silently producing an empty walk.
		return nil, fmt.Errorf("%s: only IPv4 paths are supported", ip)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, fmt.Errorf("unprivileged ICMP socket: %w "+
			"(allow it with sysctl -w net.ipv4.ping_group_range='0 2147483647', or run as root)", err)
	}
	// Without this the whole walk is silent: time-exceeded lands on the error
	// queue, and nothing on the normal receive path ever arrives.
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVERR, 1); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("IP_RECVERR: %w", err)
	}
	sa := &unix.SockaddrInet4{}
	copy(sa.Addr[:], dst.To4())
	// Connecting is what makes IP_MTU meaningful: the kernel tracks a path MTU
	// per destination, and an unconnected socket has no destination to track.
	if err := unix.Connect(fd, sa); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("connect %s: %w", ip, err)
	}
	return &prober{fd: fd, sa: sa, dst: dst.To4(), id: os.Getpid() & 0xffff}, nil
}

func (p *prober) close() { unix.Close(p.fd) }

func (p *prober) setTTL(ttl int) error {
	return unix.SetsockoptInt(p.fd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
}

func (p *prober) setTimeout(d time.Duration) {
	tv := unix.NsecToTimeval(int64(d))
	_ = unix.SetsockoptTimeval(p.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
}

func (p *prober) send(seq, payload int) error {
	m := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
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
	info    uint32 // for frag-needed: the next-hop MTU
	got     bool
}

// recv waits for either a genuine echo reply or an ICMP error.
func (p *prober) recv() reply {
	buf := make([]byte, 2048)
	if n, _, err := unix.Recvfrom(p.fd, buf, 0); err == nil {
		if m, perr := icmp.ParseMessage(1, buf[:n]); perr == nil && m.Type == ipv4.ICMPTypeEchoReply {
			return reply{echoed: true, hop: p.dst, got: true}
		}
		return reply{got: false}
	}
	return p.recvErr()
}

// recvErr pulls one message off the error queue and decodes the kernel's
// struct sock_extended_err, which is followed by the offending hop's address.
//
//	struct sock_extended_err {
//	    __u32 ee_errno;  __u8 ee_origin; __u8 ee_type;
//	    __u8  ee_code;   __u8 ee_pad;    __u32 ee_info;  __u32 ee_data;
//	};  // 16 bytes, then SO_EE_OFFENDER: struct sockaddr_in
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
		if scm.Header.Level != unix.IPPROTO_IP || scm.Header.Type != unix.IP_RECVERR {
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
		}
		// SO_EE_OFFENDER — the router that sent the ICMP error.
		if len(d) >= 24 {
			if fam := binary.LittleEndian.Uint16(d[16:18]); fam == unix.AF_INET {
				r.hop = net.IPv4(d[20], d[21], d[22], d[23])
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

	var hops []Hop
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
		p.setTimeout(opts.ProbeTimeout)

		start := time.Now()
		if err := p.send(ttl, 16); err != nil {
			return hops, fmt.Errorf("send at TTL %d: %w", ttl, err)
		}
		r := p.recv()
		rtt := time.Since(start)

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
			// Type 3 is "destination unreachable" — the path has an opinion and
			// it is a rejection, not a transit hop.
			if r.icmpTyp == 3 {
				h.Unreach = unreachText(r.code)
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

// ProbeMTU finds the largest packet the path will actually carry.
//
// IP_PMTUDISC_PROBE is the key: it sets DF *and* tells the kernel to ignore its
// cached path MTU, so narc can send right up to the interface MTU instead of
// being refused locally at whatever the kernel last learned. Without it a
// previously-discovered small MTU makes every larger probe fail with EMSGSIZE
// and narc would "measure" the cache rather than the path.
func ProbeMTU(ctx context.Context, ip string, opts Options) (MTU, error) {
	m := MTU{}
	p, err := newProber(ip)
	if err != nil {
		return m, err
	}
	defer p.close()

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
	if k, err := unix.GetsockoptInt(p.fd, unix.IPPROTO_IP, unix.IP_MTU); err == nil {
		m.Kernel = k
	}
	if err := unix.SetsockoptInt(p.fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE); err != nil {
		return m, fmt.Errorf("IP_MTU_DISCOVER=PROBE: %w", err)
	}
	_ = p.setTTL(64)

	// The floor. RFC 791 guarantees 576, and nothing below it is a path anyone
	// can use, so a target that won't answer at this size isn't answering at all.
	const floor = 576
	send := func(size int) (probeResult, uint32) {
		payload := size - probeOverhead
		if payload < 0 {
			return probeUnsendable, 0
		}
		p.drainErrors()
		p.setTimeout(opts.ProbeTimeout)
		if err := p.send(9000+size%1000, payload); err != nil {
			if errors.Is(err, unix.EMSGSIZE) {
				return probeTooBig, 0
			}
			return probeUnsendable, 0
		}
		r := p.recv()
		switch {
		case r.echoed:
			return probeReplied, 0
		case r.got && r.icmpTyp == 3 && r.code == 4:
			return probeLost, r.info // a hop told us the next-hop MTU
		default:
			return probeLost, 0
		}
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
	if res, _ := send(floor); res != probeReplied {
		if res2, _ := send(floor); res2 != probeReplied {
			return m, errors.New("target does not answer ICMP echo, so the path MTU can't be measured")
		}
	}
	m.Probed = true

	// If the ceiling itself gets through there is nothing to search for.
	if res, sig := send(m.Ceiling); res == probeReplied {
		m.Measured = m.Ceiling
		return classifyMTU(m), nil
	} else if sig != 0 {
		m.Signalled = int(sig)
	}

	// Binary search the largest size that survives. ~10 probes for a 1500-byte
	// ceiling, and each one that succeeds costs only an RTT.
	lo, hi := floor, m.Ceiling
	for lo < hi {
		select {
		case <-ctx.Done():
			m.Measured = lo
			return classifyMTU(m), ctx.Err()
		default:
		}
		mid := (lo + hi + 1) / 2
		res, sig := send(mid)
		if sig != 0 {
			m.Signalled = int(sig)
		}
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
	m.Measured = lo
	return classifyMTU(m), nil
}

// outgoingMTU finds the MTU of the interface the kernel would use to reach ip,
// by matching the address the route picks against the configured interfaces.
func outgoingMTU(ip string) int {
	// A UDP "connect" performs a route lookup without sending anything, which is
	// the cheapest way to ask the kernel which local address it would use.
	c, err := net.Dial("udp4", net.JoinHostPort(ip, "9"))
	if err != nil {
		return 0
	}
	defer c.Close()
	local, _, err := net.SplitHostPort(c.LocalAddr().String())
	if err != nil {
		return 0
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
