//go:build linux

package conns

import (
	"context"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The /proc/net row format is a stable kernel ABI narc parses by hand. The
// fixtures below are captured verbatim from a running Fedora 7.1 kernel —
// including the trailing-space padding, which is load-bearing for a parser
// built on strings.Fields.

func TestParseHexAddr(t *testing.T) {
	tests := []struct {
		name     string
		tok      string
		wantIP   string
		wantPort int
	}{
		// Captured rows. The kernel writes each 32-bit word little-endian, so
		// 3500007F is 127.0.0.53 and not 53.0.0.127.
		{"ipv4 loopback resolver", "3500007F:0035", "127.0.0.53", 53},
		{"ipv4 wildcard", "00000000:6B6C", "0.0.0.0", 27500},
		{"ipv6 loopback", "00000000000000000000000001000000:0277", "::1", 631},
		{"ipv6 wildcard", "00000000000000000000000000000000:14EB", "::", 5355},
		// Malformed input: a short read of /proc, or a format the kernel
		// doesn't actually emit. Neither may panic.
		{"no colon", "3500007F", "", 0},
		{"empty", "", "", 0},
		{"odd length address", "350007F:0035", "", 53},
		{"non-hex address", "ZZZZZZZZ:0035", "0.0.0.0", 53},
		{"non-hex port", "3500007F:ZZZZ", "127.0.0.53", 0},
		{"port only", ":0050", "", 80},
		// Found by FuzzParseHexAddr: a port field wider than 16 bits used to
		// wrap through int and come out negative. No kernel writes this, but a
		// negative port would have reached the JSON output intact.
		{"port field overflows int", ":8000000000000000", "", 0},
		{"port above 65535", "3500007F:1FFFF", "127.0.0.53", 0},
		{"highest valid port", "3500007F:FFFF", "127.0.0.53", 65535},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, port := parseHexAddr(tt.tok)
			if ip != tt.wantIP || port != tt.wantPort {
				t.Errorf("parseHexAddr(%q) = %q, %d; want %q, %d",
					tt.tok, ip, port, tt.wantIP, tt.wantPort)
			}
		})
	}
}

func TestParseHexAddrAgainstLiveKernel(t *testing.T) {
	// Round-trip the real table: every address token this kernel is emitting
	// right now must decode to something net.ParseIP accepts. Guards against a
	// format assumption that holds only for the handful of rows above.
	socks, err := parseProcNet(procTable{"/proc/net/tcp", "tcp", false})
	if err != nil {
		t.Skipf("no /proc/net/tcp: %v", err)
	}
	if len(socks) == 0 {
		t.Skip("no TCP sockets on this host")
	}
	for _, s := range socks {
		if s.LocalAddr == "" {
			t.Errorf("row with unparseable local address: %+v", s)
		}
		if s.LocalPort < 0 || s.LocalPort > 65535 {
			t.Errorf("local port out of range: %+v", s)
		}
		if strings.HasPrefix(s.State, "UNKNOWN(") {
			t.Errorf("live kernel emitted a state narc does not know: %s", s.State)
		}
	}
}

func TestStateName(t *testing.T) {
	tests := []struct {
		code string
		udp  bool
		want string
	}{
		{"01", false, "ESTABLISHED"},
		{"0A", false, "LISTEN"},
		{"08", false, "CLOSE_WAIT"},
		{"06", false, "TIME_WAIT"},
		// The kernel writes uppercase hex; tolerate lowercase rather than
		// report a real state as unknown.
		{"0a", false, "LISTEN"},
		// UDP has no state machine, so its codes are rendered the way ss does.
		// Note the asymmetry this pins: code 01 is "ESTABLISHED" on a TCP row
		// and "ESTAB" on a UDP row, and `narc conns` prints both in one table.
		// Asserted as-is rather than quietly normalised — the strings are
		// user-visible output and column widths depend on them.
		{"07", true, "UNCONN"},
		{"01", true, "ESTAB"},
		{"0A", true, "UNCONN"},
		// An unrecognised code is surfaced, not silently dropped or guessed.
		{"FF", false, "UNKNOWN(FF)"},
		{"", false, "UNKNOWN()"},
	}
	for _, tt := range tests {
		if got := stateName(tt.code, tt.udp); got != tt.want {
			t.Errorf("stateName(%q, udp=%v) = %q, want %q", tt.code, tt.udp, got, tt.want)
		}
	}
}

// procNetTCP is captured verbatim, trailing spaces included.
const procNetTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode                                                     
   0: 00000000:6B6C 00000000:0000 0A 00000000:00000000 00:00000000 00000000   973        0 52347 1 00000000cdf86538 100 0 0 10 0                     
   1: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   193        0 15650 1 00000000192610c9 100 0 0 10 5                     
   2: 0100007F:1F90 0100007F:C1B4 01 00000048:00000012 00:00000000 00000000  1000        0 91234 1 000000001a2b3c4d 20 4 30 10 -1                    
`

func TestParseProcNetRows(t *testing.T) {
	socks, err := parseProcNetRows(strings.NewReader(procNetTCP), procTable{"/proc/net/tcp", "tcp", false})
	if err != nil {
		t.Fatalf("parseProcNetRows: %v", err)
	}
	if len(socks) != 3 {
		t.Fatalf("got %d sockets, want 3 (header row must be skipped)", len(socks))
	}

	// The established row carries every field narc reads, so assert all of it.
	got := socks[2]
	want := Socket{
		Proto: "tcp", LocalAddr: "127.0.0.1", LocalPort: 8080,
		RemoteAddr: "127.0.0.1", RemotePort: 49588,
		State: "ESTABLISHED", Inode: 91234, UID: 1000,
		TxQueue: 0x48, RxQueue: 0x12,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("row 2:\n got %+v\nwant %+v", got, want)
	}

	if socks[0].State != "LISTEN" || socks[0].UID != 973 {
		t.Errorf("row 0 = %+v, want LISTEN uid 973", socks[0])
	}
}

func TestParseProcNetRowsMalformed(t *testing.T) {
	// Short rows are skipped, not partially parsed; a truncated read of /proc
	// (it is not atomic) must not produce a socket with garbage fields.
	in := procNetTCP + "   3: 0100007F:1F90 0100007F\n   4:\n\n" +
		"   5: 0100007F:1F90 0100007F:C1B4 01 00000000:00000000 00:00000000 00000000  x  0 y 1 z\n"
	socks, err := parseProcNetRows(strings.NewReader(in), procTable{"/proc/net/tcp", "tcp", false})
	if err != nil {
		t.Fatalf("parseProcNetRows: %v", err)
	}
	if len(socks) != 4 {
		t.Fatalf("got %d sockets, want 4 (three valid rows plus the non-numeric one)", len(socks))
	}
	// Non-numeric uid/inode degrade to zero rather than dropping the socket:
	// the address is still true and still worth showing.
	last := socks[3]
	if last.UID != 0 || last.Inode != 0 {
		t.Errorf("non-numeric uid/inode = %d/%d, want 0/0", last.UID, last.Inode)
	}
	if last.LocalAddr != "127.0.0.1" {
		t.Errorf("address lost on a row with bad numerics: %+v", last)
	}
}

func TestParseProcNetRowsEmpty(t *testing.T) {
	for _, in := range []string{"", "\n", "  sl  local_address\n"} {
		socks, err := parseProcNetRows(strings.NewReader(in), procTable{"/proc/net/tcp", "tcp", false})
		if err != nil {
			t.Errorf("parseProcNetRows(%q): %v", in, err)
		}
		if len(socks) != 0 {
			t.Errorf("parseProcNetRows(%q) = %d sockets, want 0", in, len(socks))
		}
	}
}

func TestParseQueueRejectsUnrepresentableDepths(t *testing.T) {
	// Same class as the port overflow: a wrapped-negative queue depth reads as
	// "nothing queued" to the backlog checks, hiding what they exist to find.
	tests := []struct {
		in   string
		want int
	}{
		{"00000048", 72},
		{"00000000", 0},
		{"7FFFFFFF", 2147483647},
		{"FFFFFFFFFFFFFFFF", 0}, // would wrap to -1
		{"8000000000000000", 0},
		{"zz", 0},
		{"", 0},
	}
	for _, tt := range tests {
		if got := parseQueue(tt.in); got != tt.want {
			t.Errorf("parseQueue(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func FuzzParseHexAddr(f *testing.F) {
	for _, s := range []string{"3500007F:0035", "00000000000000000000000001000000:0277", "", ":", "Z:Z"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, tok string) {
		ip, port := parseHexAddr(tok)
		if port < 0 {
			t.Errorf("negative port %d from %q", port, tok)
		}
		if ip != "" && strings.ContainsAny(ip, " \t\n") {
			t.Errorf("whitespace in decoded address %q from %q", ip, tok)
		}
	})
}

func FuzzParseProcNetRows(f *testing.F) {
	f.Add(procNetTCP)
	f.Add("")
	f.Fuzz(func(t *testing.T, in string) {
		_, _ = parseProcNetRows(strings.NewReader(in), procTable{"/proc/net/tcp", "tcp", false})
	})
}

// ---- ⑮: the /proc walk is interruptible and stops early -------------------

func TestAttributeProcessesHonoursContext(t *testing.T) {
	// An already-cancelled context must not produce a full walk of every fd on
	// the box. Before ⑮ this ignored ctx entirely, so --timeout and Ctrl-C were
	// advisory: a --watch refresh on a busy server ran to completion regardless.
	socks := []Socket{{Inode: 1}, {Inode: 2}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		attributeProcesses(ctx, socks, nil)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("attributeProcesses ignored a cancelled context")
	}
	// Inodes 1 and 2 are not real sockets, so nothing should have been attributed
	// either way — the point is that it returned, not what it found.
	for _, s := range socks {
		if s.PID != 0 {
			t.Errorf("attributed a socket under a cancelled context: %+v", s)
		}
	}
}

func TestAttributeProcessesEmptyWantIsNoWalk(t *testing.T) {
	// Inode 0 means "no inode" — a socket narc can never attribute. A list of
	// only those must not walk /proc at all.
	socks := []Socket{{Inode: 0}, {Inode: 0}}
	attributeProcesses(context.Background(), socks, nil)
	for _, s := range socks {
		if s.PID != 0 || s.Process != "" {
			t.Errorf("attributed an inode-less socket: %+v", s)
		}
	}
}

func TestAttributeProcessesFindsOwnSocket(t *testing.T) {
	// The real thing, against this process: open a listener, find its inode in
	// the live table, and confirm the walk attributes it back to us. This is
	// what the early-exit change could plausibly break — stopping the walk one
	// process too soon would silently drop attribution.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	socks, err := parseProcNet(procTable{"/proc/net/tcp", "tcp", false})
	if err != nil {
		t.Skipf("no /proc/net/tcp: %v", err)
	}
	var mine []Socket
	for _, s := range socks {
		if s.LocalPort == port {
			mine = append(mine, s)
		}
	}
	if len(mine) == 0 {
		t.Skipf("listener on :%d not visible in /proc/net/tcp", port)
	}

	attributeProcesses(context.Background(), mine, nil)
	self := os.Getpid()
	for _, s := range mine {
		if s.PID != self {
			t.Errorf("socket on :%d attributed to pid %d, want this process (%d)", port, s.PID, self)
		}
	}
}

// ownListener returns this test process's listening socket as the table sees it.
func ownListener(t *testing.T) []Socket {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	socks, err := parseProcNet(procTable{"/proc/net/tcp", "tcp", false})
	if err != nil {
		t.Skipf("no /proc/net/tcp: %v", err)
	}
	var mine []Socket
	for _, s := range socks {
		if s.LocalPort == port {
			mine = append(mine, s)
		}
	}
	if len(mine) == 0 {
		t.Skipf("listener on :%d not visible", port)
	}
	return mine
}

// BUG-05: with a cgroup on the socket, only that cgroup's processes are read.
func TestAttributeScopedToCgroup(t *testing.T) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || !strings.HasPrefix(string(b), "0::") {
		t.Skip("no cgroup v2 here")
	}
	path := strings.TrimSpace(strings.TrimPrefix(string(b), "0::"))
	mine := ownListener(t)
	for i := range mine {
		mine[i].cgroupPath = path
	}
	cache := attributeProcesses(context.Background(), mine, nil)
	if mine[0].PID != os.Getpid() {
		t.Fatalf("scoped walk found pid %d, want %d", mine[0].PID, os.Getpid())
	}
	if _, ok := cache[mine[0].Inode]; !ok {
		t.Error("the owner was not cached for the next cycle")
	}

	// A cgroup that holds nobody must not fall back to the full walk.
	for i := range mine {
		mine[i].PID, mine[i].Process, mine[i].cgroupPath = 0, "", "/narc-test-no-such-cgroup"
	}
	attributeProcesses(context.Background(), mine, nil)
	if mine[0].PID != 0 {
		t.Errorf("an empty cgroup still found pid %d: the walk was not scoped", mine[0].PID)
	}
}

// A cached owner is trusted only while the same program holds that pid.
func TestAttributeCacheRejectsReusedPid(t *testing.T) {
	mine := ownListener(t)
	ino := mine[0].Inode
	stale := map[uint64]owner{ino: {pid: os.Getpid(), comm: "not-this-program"}}
	attributeProcesses(context.Background(), mine, stale)
	if mine[0].Process == "not-this-program" || mine[0].PID != os.Getpid() {
		t.Errorf("trusted a stale cache entry: %+v", mine[0])
	}
	good := map[uint64]owner{ino: {pid: 4242, comm: readComm(os.Getpid())}}
	for i := range mine {
		mine[i].PID, mine[i].Process = 0, ""
	}
	attributeProcesses(context.Background(), mine, good)
	if mine[0].PID == 4242 && readComm(4242) != readComm(os.Getpid()) {
		t.Errorf("trusted pid 4242 though it is not this program")
	}
}
