//go:build linux

package conns

import (
	"context"
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// diagMsgBytes builds one SOCK_DIAG_BY_FAMILY reply, so the decoder can be
// tested against bytes narc constructs rather than only against whatever this
// kernel happens to be running.
func diagMsgBytes(seq uint32, family, state uint8, sport, dport uint16,
	src, dst []byte, rq, wq, uid, inode uint32, attrs []byte) []byte {

	payload := make([]byte, sizeofInetDiagMsg)
	payload[0] = family
	payload[1] = state
	binary.BigEndian.PutUint16(payload[4:6], sport)
	binary.BigEndian.PutUint16(payload[6:8], dport)
	copy(payload[8:24], src)
	copy(payload[24:40], dst)
	binary.LittleEndian.PutUint32(payload[56:60], rq)
	binary.LittleEndian.PutUint32(payload[60:64], wq)
	binary.LittleEndian.PutUint32(payload[64:68], uid)
	binary.LittleEndian.PutUint32(payload[68:72], inode)
	payload = append(payload, attrs...)

	msg := make([]byte, unix.SizeofNlMsghdr)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(unix.SizeofNlMsghdr+len(payload)))
	binary.LittleEndian.PutUint16(msg[4:6], sockDiagByFamily)
	binary.LittleEndian.PutUint32(msg[8:12], seq)
	return append(msg, payload...)
}

func cgroupAttr(id uint64) []byte {
	a := make([]byte, 12)
	binary.LittleEndian.PutUint16(a[0:2], 12)
	binary.LittleEndian.PutUint16(a[2:4], inetDiagCgroupID)
	binary.LittleEndian.PutUint64(a[4:12], id)
	return a
}

func doneMsg(seq uint32) []byte {
	msg := make([]byte, unix.SizeofNlMsghdr)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(unix.SizeofNlMsghdr))
	binary.LittleEndian.PutUint16(msg[4:6], unix.NLMSG_DONE)
	binary.LittleEndian.PutUint32(msg[8:12], seq)
	return msg
}

var tcpReq = diagRequest{unix.AF_INET, unix.IPPROTO_TCP, "tcp", false}

func TestParseDiagMessagesDecodesSocket(t *testing.T) {
	b := diagMsgBytes(1, unix.AF_INET, 1 /* ESTABLISHED */, 40276, 443,
		[]byte{192, 168, 1, 169}, []byte{35, 190, 46, 17},
		12, 34, 1000, 46295, cgroupAttr(13096))
	b = append(b, doneMsg(1)...)

	socks, done, err := parseDiagMessages(b, 1, tcpReq)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !done {
		t.Error("expected done after NLMSG_DONE")
	}
	if len(socks) != 1 {
		t.Fatalf("got %d sockets, want 1", len(socks))
	}
	s := socks[0]
	if s.LocalAddr != "192.168.1.169" || s.LocalPort != 40276 {
		t.Errorf("local = %s:%d", s.LocalAddr, s.LocalPort)
	}
	if s.RemoteAddr != "35.190.46.17" || s.RemotePort != 443 {
		t.Errorf("remote = %s:%d", s.RemoteAddr, s.RemotePort)
	}
	if s.State != "ESTABLISHED" {
		t.Errorf("state = %q", s.State)
	}
	// rqueue/wqueue are read in that order; swapping them would silently
	// invert every backlog reading narc reports.
	if s.RxQueue != 12 || s.TxQueue != 34 {
		t.Errorf("queues = rx %d tx %d, want rx 12 tx 34", s.RxQueue, s.TxQueue)
	}
	if s.UID != 1000 || s.Inode != 46295 {
		t.Errorf("uid/inode = %d/%d", s.UID, s.Inode)
	}
	if s.cgroupID != 13096 {
		t.Errorf("cgroupID = %d, want 13096", s.cgroupID)
	}
}

// The netlink and /proc paths must spell states identically — they feed the
// same analyze(), which switches on the string.
func TestDiagStateMatchesProcState(t *testing.T) {
	for hex, want := range tcpStates {
		var code uint8
		for i := 0; i < len(hex); i++ {
			c := hex[i]
			var v uint8
			switch {
			case c >= '0' && c <= '9':
				v = c - '0'
			case c >= 'A' && c <= 'F':
				v = c - 'A' + 10
			}
			code = code<<4 | v
		}
		if got := diagState(code, false); got != want {
			t.Errorf("state %s: netlink says %q, /proc says %q", hex, got, want)
		}
	}
	if got := diagState(1, true); got != "ESTAB" {
		t.Errorf("udp state 1 = %q, want ESTAB", got)
	}
	if got := diagState(7, true); got != "UNCONN" {
		t.Errorf("udp state 7 = %q, want UNCONN", got)
	}
}

func TestParseDiagMessagesRejectsBadLengths(t *testing.T) {
	cases := []struct {
		name string
		b    []byte
	}{
		{"length shorter than the header", func() []byte {
			b := make([]byte, unix.SizeofNlMsghdr)
			binary.LittleEndian.PutUint32(b[0:4], 4)
			return b
		}()},
		{"length past the buffer", func() []byte {
			b := make([]byte, unix.SizeofNlMsghdr)
			binary.LittleEndian.PutUint32(b[0:4], 4096)
			return b
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseDiagMessages(tc.b, 0, tcpReq)
			if err == nil {
				t.Error("want an error, got none")
			}
		})
	}
}

// A reply too short to hold an inet_diag_msg must be dropped, not decoded out
// of adjacent memory.
func TestParseDiagMessagesDropsShortPayload(t *testing.T) {
	b := make([]byte, unix.SizeofNlMsghdr+8)
	binary.LittleEndian.PutUint32(b[0:4], uint32(len(b)))
	binary.LittleEndian.PutUint16(b[4:6], sockDiagByFamily)
	socks, _, err := parseDiagMessages(b, 0, tcpReq)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(socks) != 0 {
		t.Errorf("got %d sockets from a truncated reply, want 0", len(socks))
	}
}

func TestParseDiagMessagesReportsKernelError(t *testing.T) {
	b := make([]byte, unix.SizeofNlMsghdr+4)
	binary.LittleEndian.PutUint32(b[0:4], uint32(len(b)))
	binary.LittleEndian.PutUint16(b[4:6], unix.NLMSG_ERROR)
	// The kernel reports a negative errno; the conversion has to go through a
	// variable, as uint32(constant -1) is a compile error.
	var errno int32 = -int32(unix.EPERM)
	binary.LittleEndian.PutUint32(b[unix.SizeofNlMsghdr:], uint32(errno))
	_, done, err := parseDiagMessages(b, 0, tcpReq)
	if err == nil {
		t.Fatal("want an error for a kernel EPERM reply")
	}
	if !done {
		t.Error("an error reply ends the dump")
	}
}

// Replies carrying another dump's sequence number must not be mixed in.
func TestParseDiagMessagesSkipsForeignSequence(t *testing.T) {
	b := diagMsgBytes(99, unix.AF_INET, 1, 1, 2, []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, 0, 0, 0, 1, nil)
	b = append(b, diagMsgBytes(7, unix.AF_INET, 1, 3, 4, []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, 0, 0, 0, 2, nil)...)
	socks, _, err := parseDiagMessages(b, 7, tcpReq)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(socks) != 1 || socks[0].Inode != 2 {
		t.Fatalf("got %+v, want only the seq-7 socket (inode 2)", socks)
	}
}

func TestDiagAttrsStopsAtBadLength(t *testing.T) {
	b := []byte{0x02, 0x00, 0x15, 0x00} // length 2: smaller than the header
	if got := diagAttrs(b); len(got) != 0 {
		t.Errorf("got %d attrs from a malformed list, want 0", len(got))
	}
}

// FuzzParseDiagMessages guards the decoder the way the mDNS and banner parsers
// are guarded: the kernel is trusted, but a panic here would be reachable from
// a bug anywhere in the length arithmetic.
func FuzzParseDiagMessages(f *testing.F) {
	f.Add(diagMsgBytes(1, unix.AF_INET, 1, 80, 443, []byte{127, 0, 0, 1}, []byte{127, 0, 0, 1}, 0, 0, 0, 1, cgroupAttr(42)))
	f.Add(doneMsg(1))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _ = parseDiagMessages(b, 1, tcpReq)
		_, _, _ = parseDiagMessages(b, 1, diagRequest{unix.AF_INET6, unix.IPPROTO_UDP, "udp6", true})
	})
}

// BenchmarkTableRead is the measurement that separates netlink's contribution
// from the /proc/<pid>/fd walk that dominates the end-to-end command. Run it
// against a host with a large socket table to see the difference.
func BenchmarkTableRead(b *testing.B) {
	ctx := context.Background()
	if _, err := netlinkSockets(ctx, true); err != nil {
		b.Skipf("netlink unavailable: %v", err)
	}
	b.Run("netlink", func(b *testing.B) {
		for b.Loop() {
			if _, err := netlinkSockets(ctx, true); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("proc", func(b *testing.B) {
		for b.Loop() {
			if _, err := procSockets(ctx, true); err != nil {
				b.Fatal(err)
			}
		}
	})
}
