//go:build linux

package conns

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/plain"
)

// localCollector reads this host's connection tables, preferring netlink
// sock_diag and falling back to /proc/net/*.
type localCollector struct {
	opts Options
	// owners remembers which process held each socket inode, across Collect
	// calls. A socket keeps its owner for life (fd passing aside), so in
	// --watch only the sockets that are new since the last cycle need a walk.
	owners map[uint64]owner
}

// owner is the process that holds a socket.
type owner struct {
	pid  int
	comm string
}

func newLocal(opts Options) (Collector, error) {
	return &localCollector{opts: opts, owners: map[uint64]owner{}}, nil
}

// Support reports whether this build can read the host's socket table, and how.
// It probes netlink rather than assuming it, because sock_diag is filtered by
// some container runtimes and absent from kernels without the diag modules —
// and a capability narc claims but doesn't have is the failure mode that made
// "measure, don't infer" a rule here.
func Support() (bool, string) {
	if err := diagProbe(); err == nil {
		detail := "netlink sock_diag + /proc/<pid>/fd inode matching"
		if cgroupSupported() {
			detail += " (+ cgroup v2 unit attribution)"
		}
		return true, detail
	}
	return true, "/proc/net/{tcp,tcp6,udp,udp6} + /proc/<pid>/fd inode matching (netlink unavailable)"
}

func (c *localCollector) Close() error { return nil }

// procTable is one /proc/net file and the protocol label its rows carry.
type procTable struct {
	path  string
	proto string
	udp   bool
}

func (c *localCollector) Collect(ctx context.Context) (*Report, error) {
	host, _ := os.Hostname()
	r := &Report{Host: host, CollectedAt: time.Now()}

	socks, err := netlinkSockets(ctx, c.opts.IncludeUDP)
	if err != nil {
		// Netlink is the fast path, not a requirement. It is unavailable on
		// kernels built without the diag modules and filtered by some container
		// seccomp profiles, and in both cases /proc still answers. The error is
		// not surfaced: the report is identical either way apart from unit
		// attribution, and `narc caps` is where the source belongs.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		socks, err = procSockets(ctx, c.opts.IncludeUDP)
		if err != nil {
			return nil, err
		}
	}

	if c.opts.Dumped != nil {
		c.opts.Dumped()
	}
	for _, s := range socks {
		if s.State == "LISTEN" {
			r.listeners = append(r.listeners, s)
			if !c.opts.IncludeListen {
				continue
			}
		}
		r.Sockets = append(r.Sockets, s)
	}

	attributeUnits(r.Sockets)
	c.owners = attributeProcesses(ctx, r.Sockets, c.owners)
	r.local = localAddrs()
	r.attribute = func(ls []Socket) {
		// Only the one listener a local SYN_SENT pile-up points at; its owner
		// is not cached, so the --watch cache stays the size of the table.
		attributeUnits(ls)
		attributeProcesses(ctx, ls, nil)
	}
	r.again = func() map[[2]string]bool {
		if c.opts.OneLook {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(secondLook):
		}
		later, err := netlinkSockets(ctx, false)
		if err != nil {
			later, err = procSockets(ctx, false)
		}
		if err != nil {
			return nil
		}
		return stillWaiting(later)
	}
	r.analyze(c.opts)
	return r, nil
}

// procSockets reads the socket table from /proc/net/*. This is the fallback for
// hosts where netlink sock_diag is unavailable; it stays because it is the only
// reader that works under a seccomp profile that blocks AF_NETLINK, and because
// it is the fuzzed one.
func procSockets(ctx context.Context, includeUDP bool) ([]Socket, error) {
	tables := []procTable{
		{"/proc/net/tcp", "tcp", false},
		{"/proc/net/tcp6", "tcp6", false},
	}
	if includeUDP {
		tables = append(tables,
			procTable{"/proc/net/udp", "udp", true},
			procTable{"/proc/net/udp6", "udp6", true},
		)
	}

	var out []Socket
	for _, t := range tables {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		socks, err := parseProcNet(t)
		if err != nil {
			if os.IsNotExist(err) { // e.g. IPv6 disabled
				continue
			}
			return nil, err
		}
		out = append(out, socks...)
	}
	return out, nil
}

// parseProcNet reads one /proc/net/{tcp,tcp6,udp,udp6} file into Sockets.
func parseProcNet(t procTable) ([]Socket, error) {
	f, err := os.Open(t.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseProcNetRows(f, t)
}

// ParseProcNetRows exposes the /proc/net row parser to callers that have the
// bytes but not the file — specifically `remote`, which reads another host's
// tables over SSH. Reusing this rather than writing a second parser is the
// whole reason a remote posture cannot silently disagree with a local one.
func ParseProcNetRows(rd io.Reader, proto string, udp bool) ([]Socket, error) {
	return parseProcNetRows(rd, procTable{proto: proto, udp: udp})
}

// parseProcNetRows is parseProcNet minus the file, so the row format can be
// tested against captured /proc output instead of only against this kernel's.
func parseProcNetRows(rd io.Reader, t procTable) ([]Socket, error) {
	var out []Socket
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	first := true
	for sc.Scan() {
		if first { // header row
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		lip, lport := parseHexAddr(fields[1])
		rip, rport := parseHexAddr(fields[2])
		txrx := strings.SplitN(fields[4], ":", 2)
		tx, rx := 0, 0
		if len(txrx) == 2 {
			tx = parseQueue(txrx[0])
			rx = parseQueue(txrx[1])
		}
		uid, _ := strconv.Atoi(fields[7])
		inode := parseDec(fields[9])

		out = append(out, Socket{
			Proto:      t.proto,
			LocalAddr:  lip,
			LocalPort:  lport,
			RemoteAddr: rip,
			RemotePort: rport,
			State:      stateName(fields[3], t.udp),
			Inode:      inode,
			UID:        uid,
			TxQueue:    tx,
			RxQueue:    rx,
		})
	}
	return out, sc.Err()
}

// attributeProcesses fills PID/Process by matching socket inodes to the
// symlinks under /proc/<pid>/fd, and returns the owner cache for the next call.
// Unreadable pids (permission) are skipped — narc runs as root in the field,
// so it normally sees everything.
//
// This is finding ⑮ (BUG-05). No netlink attribute carries a pid, so the fd
// symlinks are the only source — but most of the box does not need reading:
//
//   - The netlink reply carries each socket's cgroup, and a cgroup's
//     cgroup.procs lists the only processes that can be holding it. So only
//     those processes are walked. A 200,000-fd process in another service
//     used to be read in full whenever any one socket was unresolvable (a
//     root-owned listener, for an unprivileged user — which is every run with
//     --listen); now it is never opened.
//   - Owners are remembered across calls, checked against the pid still
//     existing, so a --watch cycle walks only for sockets it has not seen.
//   - Sockets with no cgroup (the /proc fallback, kernels before 5.5, cgroup
//     v1) still get the full walk, with the two old bounds: ctx is honoured
//     between processes, and the walk stops once every inode has an owner.
//
// Partial attribution is deliberately kept when ctx expires. A socket with no
// PID renders as blank, which is what an unattributable socket looks like
// anyway; throwing away the rows already resolved would turn a slow answer
// into no answer.
func attributeProcesses(ctx context.Context, socks []Socket, cache map[uint64]owner) map[uint64]owner {
	found := map[uint64]owner{}
	want := map[uint64]bool{}
	scoped := map[string]bool{} // cgroup paths whose processes may hold a wanted inode
	unscoped := false           // some wanted inode has no cgroup: needs the full walk
	alive := map[int]bool{}
	for _, s := range socks {
		if s.Inode == 0 || want[s.Inode] {
			continue
		}
		if o, ok := cache[s.Inode]; ok && stillOwns(o, alive) {
			found[s.Inode] = o
			continue
		}
		want[s.Inode] = true
		if s.cgroupPath != "" {
			scoped[s.cgroupPath] = true
		} else {
			unscoped = true
		}
	}

	if len(want) > 0 {
		var pids []int
		if unscoped {
			pids = allPids()
		} else {
			pids = cgroupPids(scoped)
		}
		walkFds(ctx, pids, want, found)
	}

	for i := range socks {
		if o, ok := found[socks[i].Inode]; ok {
			socks[i].PID = o.pid
			socks[i].Process = o.comm
		}
	}
	return found // only live inodes: the cache never outgrows the table
}

// walkFds reads the fd symlinks of pids until every wanted inode has an owner.
func walkFds(ctx context.Context, pids []int, want map[uint64]bool, found map[uint64]owner) {
	left := len(want)
	for _, pid := range pids {
		if left == 0 || ctx.Err() != nil {
			return
		}
		pdir := "/proc/" + strconv.Itoa(pid)
		fds, err := os.ReadDir(pdir + "/fd")
		if err != nil {
			continue // process gone or not ours
		}
		var comm string
		for _, fd := range fds {
			link, err := os.Readlink(pdir + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			ino := parseDec(strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]"))
			if !want[ino] {
				continue
			}
			if _, seen := found[ino]; seen {
				continue
			}
			if comm == "" {
				comm = readComm(pid)
			}
			found[ino] = owner{pid, comm}
			left--
		}
	}
}

func allPids() []int {
	procs, _ := filepath.Glob("/proc/[0-9]*")
	out := make([]int, 0, len(procs))
	for _, p := range procs {
		if pid, err := strconv.Atoi(filepath.Base(p)); err == nil {
			out = append(out, pid)
		}
	}
	return out
}

// cgroupPids lists the processes in each cgroup. A cgroup whose list cannot be
// read contributes nothing — its sockets stay unattributed, as they would
// have after the full walk failed to read those processes' fds anyway.
func cgroupPids(paths map[string]bool) []int {
	seen := map[int]bool{}
	var out []int
	for p := range paths {
		b, err := os.ReadFile(cgroupRoot + p + "/cgroup.procs")
		if err != nil {
			continue
		}
		for _, f := range strings.Fields(string(b)) {
			if pid, err := strconv.Atoi(f); err == nil && !seen[pid] {
				seen[pid] = true
				out = append(out, pid)
			}
		}
	}
	return out
}

// stillOwns checks a cached owner is the same program at the same pid, once
// per pid per call. A socket can outlive the process that opened it (a
// pre-fork server whose children inherited it), and that pid can be reused by
// something unrelated; comparing the command name catches the reuse for the
// price of one small read.
func stillOwns(o owner, memo map[int]bool) bool {
	if v, ok := memo[o.pid]; ok {
		return v
	}
	memo[o.pid] = readComm(o.pid) == o.comm && o.comm != ""
	return memo[o.pid]
}

func readComm(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(plain.Text(string(b))) // a process names itself
}

// stateName maps the kernel's hex state code to a display name. UDP has no real
// state machine, so its codes render as UNCONN/ESTAB the way ss does.
func stateName(code string, udp bool) string {
	if udp {
		switch code {
		case "01":
			return "ESTAB"
		default:
			return "UNCONN"
		}
	}
	if s, ok := tcpStates[strings.ToUpper(code)]; ok {
		return s
	}
	return "UNKNOWN(" + code + ")"
}

// parseHexAddr decodes a /proc/net address token "AABBCCDD:PPPP" (IPv4, 8 hex
// chars) or the 32-hex-char IPv6 form into a printable IP and port. The IP is
// stored little-endian per 32-bit word, which is how the kernel writes it.
func parseHexAddr(tok string) (string, int) {
	parts := strings.SplitN(tok, ":", 2)
	if len(parts) != 2 {
		return "", 0
	}
	port := parsePort(parts[1])
	raw := parts[0]
	switch len(raw) {
	case 8: // IPv4
		v := parseHex(raw)
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, uint32(v))
		return ip.String(), port
	case 32: // IPv6: four little-endian 32-bit words
		ip := make(net.IP, 16)
		for w := 0; w < 4; w++ {
			word := uint32(parseHex(raw[w*8 : w*8+8]))
			binary.LittleEndian.PutUint32(ip[w*4:w*4+4], word)
		}
		return ip.String(), port
	default:
		return "", port
	}
}

func parseHex(s string) uint64 {
	v, _ := strconv.ParseUint(s, 16, 64)
	return v
}

// parsePort decodes the hex port half of a /proc/net address token. The kernel
// writes exactly four hex digits, so the range check never fires against a real
// table — but the conversion to int is not free: a wider field parses to a
// uint64 that wraps negative, and a negative port would then travel into the
// JSON output and every port comparison downstream. Out of range is reported as
// unknown rather than wrapped or masked into a plausible-looking port.
func parsePort(s string) int {
	v, err := strconv.ParseUint(s, 16, 64)
	if err != nil || v > 65535 {
		return 0
	}
	return int(v)
}

// parseQueue decodes a tx/rx queue depth, which the kernel writes as eight hex
// digits. Same reasoning as parsePort: a negative backlog would be read as
// "nothing queued" by the anomaly checks, hiding the very condition they look
// for. Anything that cannot be a byte count is reported as zero.
func parseQueue(s string) int {
	v, err := strconv.ParseUint(s, 16, 64)
	if err != nil || v > uint64(math.MaxInt32) {
		return 0
	}
	return int(v)
}

// parseDec parses the inode column, which /proc prints in decimal.
func parseDec(s string) uint64 {
	v, _ := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	return v
}

// localAddrs returns a test for "addr is one of this host's addresses". It
// reads the interface list once per Collect; loopback is always local.
func localAddrs() func(string) bool {
	set := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				set[n.IP.String()] = true
			}
		}
	}
	return func(addr string) bool {
		ip := net.ParseIP(addr)
		if ip == nil {
			return false
		}
		if ip.IsLoopback() || ip.IsUnspecified() {
			return true
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		return set[ip.String()]
	}
}
