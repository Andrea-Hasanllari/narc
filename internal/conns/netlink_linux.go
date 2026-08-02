//go:build linux

package conns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// This file reads the host's socket table over NETLINK_SOCK_DIAG instead of
// parsing /proc/net/{tcp,tcp6,udp,udp6}. The kernel hands back a packed binary
// record per socket, filtered kernel-side by family/protocol/state, in a single
// dump — no text formatting, no re-parsing, and no four-file walk.
//
// What netlink does NOT give us is a pid. `struct inet_diag_msg` carries family,
// state, the address pair, queue depths, uid and inode — and that is the whole
// fixed record; there is no pid field and no pid attribute. Verified against a
// live 7.1.5 kernel by dumping every attribute the kernel emits: SHUTDOWN,
// CGROUP_ID, SOCKOPT, INFO. This is also why `ss -p` still walks /proc/<pid>/fd
// itself. So netlink replaces the *table read*, not the pid attribution, and
// finding ⑮ is untouched by it — see attributeProcesses in local_linux.go.
//
// The one thing that does displace the fd walk is INET_DIAG_CGROUP_ID, handled
// in cgroup_linux.go: for "which service owns this?" the cgroup answers directly
// and costs a walk of the cgroup tree (hundreds of dirs) rather than every fd on
// the box (hundreds of thousands).

const (
	// sockDiagByFamily is SOCK_DIAG_BY_FAMILY, the only request type this
	// netlink family takes.
	sockDiagByFamily = 20

	// Attribute types on an inet_diag reply that narc reads.
	inetDiagInfo     = 2  // struct tcp_info
	inetDiagCgroupID = 21 // u64, the cgroup v2 id (kernel 5.5+)

	// sizeofInetDiagMsg is the fixed part of a reply, ahead of the attributes.
	sizeofInetDiagMsg = 72
	// sizeofInetDiagReqV2 is the request body that follows the nlmsghdr.
	sizeofInetDiagReqV2 = 56

	// allStates asks for every TCP state. The kernel indexes this bitmap by
	// state number, and state numbers start at 1, so bit 0 is unused.
	allStates = ^uint32(0)
)

// tcpStateByCode is tcpStates indexed by the kernel's numeric state, so the
// netlink path spells states exactly the way the /proc path does rather than
// growing a second, drifting copy of the same table.
var tcpStateByCode = func() []string {
	out := make([]string, 16)
	for hex, name := range tcpStates {
		var n uint64
		fmt.Sscanf(hex, "%02X", &n)
		if n < uint64(len(out)) {
			out[n] = name
		}
	}
	return out
}()

// diagRequest is one dump: a protocol on an address family.
type diagRequest struct {
	family   uint8  // unix.AF_INET | unix.AF_INET6
	protocol uint8  // unix.IPPROTO_TCP | unix.IPPROTO_UDP
	proto    string // the label narc reports: tcp, tcp6, udp, udp6
	udp      bool
}

// diagRequests returns the dumps that cover what the options ask for, in the
// same order the /proc path lists its tables so both produce comparable output.
func diagRequests(includeUDP bool) []diagRequest {
	reqs := []diagRequest{
		{unix.AF_INET, unix.IPPROTO_TCP, "tcp", false},
		{unix.AF_INET6, unix.IPPROTO_TCP, "tcp6", false},
	}
	if includeUDP {
		reqs = append(reqs,
			diagRequest{unix.AF_INET, unix.IPPROTO_UDP, "udp", true},
			diagRequest{unix.AF_INET6, unix.IPPROTO_UDP, "udp6", true},
		)
	}
	return reqs
}

// diagConn is a NETLINK_SOCK_DIAG socket.
type diagConn struct {
	fd  int
	seq uint32
	buf []byte // reused across dumps: four per collection, and it is 1 MiB
}

// dialDiag opens the netlink socket. It fails on kernels without the sock_diag
// module and inside sandboxes that filter the socket() call or the family —
// both are ordinary conditions, and the caller falls back to /proc.
func dialDiag() (*diagConn, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	// A dump of a busy server is large and arrives fast; a small receive buffer
	// gets overrun and the kernel reports ENOBUFS, losing the rest of the dump.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<21)
	// Never block forever on a kernel that stops mid-dump. This is a backstop:
	// ctx is what normally ends the loop.
	tv := unix.Timeval{Sec: 2}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	return &diagConn{fd: fd, buf: make([]byte, 1<<20)}, nil
}

func (c *diagConn) Close() error { return unix.Close(c.fd) }

// dump asks for every socket matching req and appends them to out.
func (c *diagConn) dump(ctx context.Context, req diagRequest, out []Socket) ([]Socket, error) {
	c.seq++
	seq := c.seq

	msg := make([]byte, unix.SizeofNlMsghdr+sizeofInetDiagReqV2)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg))) // nlmsg_len
	binary.LittleEndian.PutUint16(msg[4:6], sockDiagByFamily) // nlmsg_type
	binary.LittleEndian.PutUint16(msg[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.LittleEndian.PutUint32(msg[8:12], seq) // nlmsg_seq
	binary.LittleEndian.PutUint32(msg[12:16], 0)  // nlmsg_pid: kernel

	body := msg[unix.SizeofNlMsghdr:]
	body[0] = req.family
	body[1] = req.protocol
	// idiag_ext is a bitmap indexed from 1, so INET_DIAG_INFO is bit 1. This is
	// what makes the dead-peer flag possible: without it the kernel returns the
	// socket but not its health. It is requested for TCP only — UDP has no
	// tcp_info and asking for it just wastes bytes.
	body[2] = 0
	if !req.udp {
		body[2] = 1 << (inetDiagInfo - 1)
	}
	body[3] = 0 // pad
	binary.LittleEndian.PutUint32(body[4:8], allStates)
	// The rest is inet_diag_sockid, left zeroed: an empty filter means "all".

	if err := unix.Sendto(c.fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return out, fmt.Errorf("netlink send: %w", err)
	}

	for {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		n, _, err := unix.Recvfrom(c.fd, c.buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return out, fmt.Errorf("netlink recv: %w", err)
		}
		socks, done, err := parseDiagMessages(c.buf[:n], seq, req)
		out = append(out, socks...)
		if err != nil {
			return out, err
		}
		if done {
			return out, nil
		}
	}
}

// parseDiagMessages decodes one datagram of netlink replies. It is separated
// from the socket so the wire format can be tested and fuzzed against captured
// bytes rather than only against whatever this kernel happens to emit — the
// same treatment the mDNS and banner parsers got after ⑳–㉒.
//
// Every length is treated as hostile: the kernel is trusted, but this decoder
// is one bad bounds check away from the class of bug that fuzzing already found
// twice in this package.
func parseDiagMessages(b []byte, seq uint32, req diagRequest) (socks []Socket, done bool, err error) {
	for len(b) >= unix.SizeofNlMsghdr {
		length := int(binary.LittleEndian.Uint32(b[0:4]))
		typ := binary.LittleEndian.Uint16(b[4:6])
		msgSeq := binary.LittleEndian.Uint32(b[8:12])

		if length < unix.SizeofNlMsghdr || length > len(b) {
			return socks, true, errors.New("netlink: truncated message header")
		}
		payload := b[unix.SizeofNlMsghdr:length]

		// Advance past this message, rounded up to the netlink alignment. The
		// rounding is why this is computed against len(b) and not against
		// length: a final message whose length is not a multiple of 4 aligns
		// up past the end of the buffer, and slicing to that would panic even
		// though the length itself was in range.
		next := nlaAlign(length)
		last := next >= len(b)

		// A reply to an earlier, abandoned dump: skip it rather than mixing
		// two answers together.
		if msgSeq != seq {
			if last {
				break
			}
			b = b[next:]
			continue
		}

		switch typ {
		case unix.NLMSG_DONE:
			return socks, true, nil
		case unix.NLMSG_ERROR:
			if len(payload) < 4 {
				return socks, true, errors.New("netlink: malformed error reply")
			}
			// nlmsgerr.error is a negative errno.
			e := int32(binary.LittleEndian.Uint32(payload[0:4]))
			if e == 0 {
				return socks, true, nil // an ACK, not an error
			}
			return socks, true, fmt.Errorf("netlink: %w", unix.Errno(-e))
		case sockDiagByFamily:
			s, ok := parseDiagSocket(payload, req)
			if ok {
				socks = append(socks, s)
			}
		}

		if last {
			break
		}
		b = b[next:]
	}
	return socks, false, nil
}

// parseDiagSocket decodes one inet_diag_msg plus the attributes narc reads.
func parseDiagSocket(p []byte, req diagRequest) (Socket, bool) {
	if len(p) < sizeofInetDiagMsg {
		return Socket{}, false
	}
	family := p[0]
	state := p[1]

	s := Socket{
		Proto:      req.proto,
		LocalPort:  int(binary.BigEndian.Uint16(p[4:6])),
		RemotePort: int(binary.BigEndian.Uint16(p[6:8])),
		LocalAddr:  diagIP(p[8:24], family),
		RemoteAddr: diagIP(p[24:40], family),
		State:      diagState(state, req.udp),
		RxQueue:    clampQueue(binary.LittleEndian.Uint32(p[56:60])),
		TxQueue:    clampQueue(binary.LittleEndian.Uint32(p[60:64])),
		UID:        int(binary.LittleEndian.Uint32(p[64:68])),
		Inode:      uint64(binary.LittleEndian.Uint32(p[68:72])),
	}

	for _, a := range diagAttrs(p[sizeofInetDiagMsg:]) {
		switch a.typ {
		case inetDiagCgroupID:
			if len(a.data) >= 8 {
				s.cgroupID = binary.LittleEndian.Uint64(a.data[0:8])
			}
		case inetDiagInfo:
			if info, ok := parseTCPInfo(a.data); ok {
				s.Info = info
			}
		}
	}
	return s, true
}

// Offsets into struct tcp_info (linux/tcp.h). They are hardcoded rather than
// mirrored as a Go struct on purpose: the kernel has appended fields to this
// struct many times over the years, so its length varies by kernel version —
// 280 bytes on the 7.1.5 this was written against, less on older ones. Reading
// by offset with a length check means an older kernel yields fewer fields
// instead of a decode failure, and a newer one is simply longer than we need.
const (
	tiCAState      = 1
	tiRetransmits  = 2
	tiProbes       = 3
	tiBackoff      = 4
	tiRTO          = 8
	tiUnacked      = 24
	tiRetrans      = 36
	tiLastDataSent = 44
	tiLastDataRecv = 52
	tiLastAckRecv  = 56
	tiRTT          = 68
	tiTotalRetrans = 100

	// The shortest prefix narc needs. Everything past LastAckRecv is optional.
	tcpInfoMinLen = tiLastAckRecv + 4
)

// parseTCPInfo decodes the fields narc judges on, tolerating a short struct.
func parseTCPInfo(b []byte) (*TCPInfo, bool) {
	if len(b) < tcpInfoMinLen {
		return nil, false
	}
	u32 := func(off int) uint32 {
		if off+4 > len(b) {
			return 0
		}
		return binary.LittleEndian.Uint32(b[off : off+4])
	}
	return &TCPInfo{
		CAState:      b[tiCAState],
		Retransmits:  b[tiRetransmits],
		Probes:       b[tiProbes],
		Backoff:      b[tiBackoff],
		RTO:          u32(tiRTO),
		RTT:          u32(tiRTT),
		Unacked:      u32(tiUnacked),
		Retrans:      u32(tiRetrans),
		TotalRetrans: u32(tiTotalRetrans),
		LastDataSent: u32(tiLastDataSent),
		LastDataRecv: u32(tiLastDataRecv),
		LastAckRecv:  u32(tiLastAckRecv),
	}, true
}

// diagAttr is one netlink attribute (struct nlattr plus its payload).
type diagAttr struct {
	typ  uint16
	data []byte
}

// diagAttrs walks the attribute list trailing a reply, stopping at the first
// length that doesn't fit rather than trusting the declared size.
func diagAttrs(b []byte) []diagAttr {
	var out []diagAttr
	for len(b) >= 4 {
		length := int(binary.LittleEndian.Uint16(b[0:2]))
		typ := binary.LittleEndian.Uint16(b[2:4]) & 0x3fff // mask NESTED/NET_BYTEORDER
		if length < 4 || length > len(b) {
			break
		}
		out = append(out, diagAttr{typ: typ, data: b[4:length]})
		if nlaAlign(length) >= len(b) {
			break
		}
		b = b[nlaAlign(length):]
	}
	return out
}

// diagIP renders the address half of an inet_diag_sockid. The kernel always
// writes 16 bytes; only the first 4 are meaningful for AF_INET.
func diagIP(b []byte, family uint8) string {
	if len(b) < 16 {
		return ""
	}
	if family == unix.AF_INET {
		return net.IP(b[0:4]).String()
	}
	return net.IP(b[0:16]).String()
}

// diagState names the kernel's numeric socket state. UDP has no state machine,
// so it renders as UNCONN/ESTAB the way ss does — matching stateName's UDP
// handling on the /proc path.
func diagState(code uint8, udp bool) string {
	if udp {
		if code == 1 {
			return "ESTAB"
		}
		return "UNCONN"
	}
	if int(code) < len(tcpStateByCode) && tcpStateByCode[code] != "" {
		return tcpStateByCode[code]
	}
	return fmt.Sprintf("UNKNOWN(%02X)", code)
}

// clampQueue mirrors parseQueue's reasoning on the netlink path: a queue depth
// that cannot be a byte count is reported as zero rather than wrapped negative,
// because a negative backlog reads as "nothing queued" to the anomaly checks.
func clampQueue(v uint32) int {
	if v > 1<<31-1 {
		return 0
	}
	return int(v)
}

func nlaAlign(n int) int { return (n + 3) &^ 3 }

// netlinkSockets performs every dump the options call for. Any failure returns
// no sockets at all: a partial table would under-count TIME_WAIT and CLOSE_WAIT,
// and those counts are exactly what the report's flags are computed from. A
// quiet half-answer here would read as "no problems found".
func netlinkSockets(ctx context.Context, includeUDP bool) ([]Socket, error) {
	c, err := dialDiag()
	if err != nil {
		return nil, err
	}
	defer c.Close()

	var out []Socket
	for _, req := range diagRequests(includeUDP) {
		out, err = c.dump(ctx, req, out)
		if err != nil {
			// A host with IPv6 compiled out answers the AF_INET6 dump with
			// EAFNOSUPPORT; that is not a failure of the collection.
			if errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPROTONOSUPPORT) {
				continue
			}
			return nil, err
		}
	}
	return out, nil
}

// diagProbe reports whether this kernel actually answers a sock_diag dump.
// It sends a real request rather than inferring from uname or euid, because
// this is a capability check and inference is what caused the false CRITICAL
// that made "capability checks measure, don't infer" a rule.
func diagProbe() error {
	c, err := dialDiag()
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = c.dump(ctx, diagRequest{unix.AF_INET, unix.IPPROTO_TCP, "tcp", false}, nil)
	return err
}
