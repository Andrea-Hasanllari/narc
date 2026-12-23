// Package scan is narc's L2/L3 sweep engine: it fans ICMP, TCP and DNS probes
// across a CIDR in parallel and enriches the result with the kernel neighbor
// (ARP) table, then flags anomalies.
package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	probing "github.com/prometheus-community/pro-bing"

	"github.com/Andrea-Hasanllari/narc/internal/group"
	"github.com/Andrea-Hasanllari/narc/internal/oui"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// DefaultPorts is the "is anything listening" probe set: ssh, http(s), smb,
// rdp, mysql, postgres, mssql, http-alt, telnet.
var DefaultPorts = []int{22, 80, 443, 445, 3389, 3306, 5432, 1433, 8080, 23}

// OTPorts is the industrial-protocol probe set. It is **not** part of
// DefaultPorts and must never be added to it.
//
// On a plant network these are the ports that matter — a sweep that reports
// "nothing listening" on a cell full of PLCs because it only looked at ssh and
// http is worse than useless. But they are also the ports where probing carries
// real risk: some PLCs and field devices have tiny connection tables, and a few
// fault or drop their existing sessions when an unexpected connection arrives.
// A diagnostic tool that stops a production line has done more damage than the
// fault it was chasing.
//
// So this set is opt-in per run (`--ports ot`), never in `doctor`'s sweep, and
// narc only ever completes a TCP handshake and closes — it sends no protocol
// payload of its own. Reading a device's registers is a separate decision that
// has not been made.
var OTPorts = []int{
	102,   // S7comm — Siemens S7 (ISO-TSAP)
	502,   // Modbus/TCP
	1911,  // Niagara Fox — Tridium building automation
	2222,  // EtherNet/IP implicit I/O (usually UDP; TCP appears on some gear)
	4840,  // OPC UA binary
	9600,  // OMRON FINS
	20000, // DNP3
	44818, // EtherNet/IP explicit messaging (Allen-Bradley / Rockwell)
	47808, // BACnet/IP (usually UDP; listed so a TCP listener is still named)
	5007,  // Mitsubishi MELSEC / SLMP
}

// PortSet resolves a named probe set. Named sets exist so an operator can ask
// for "the industrial ports" without memorising ten numbers and without narc
// having to guess from the subnet what kind of site it is on.
func PortSet(name string) ([]int, bool) {
	switch name {
	case "default":
		return append([]int(nil), DefaultPorts...), true
	case "ot", "industrial":
		return append([]int(nil), OTPorts...), true
	case "all":
		return append(append([]int(nil), DefaultPorts...), OTPorts...), true
	}
	return nil, false
}

// DefaultMaxHosts bounds how many addresses one sweep will expand to. A
// mistyped prefix is the likeliest way to hit it — /8 is 16.7M addresses and
// any IPv6 prefix wider than /97 is beyond counting — so narc refuses up front
// rather than allocating until the OOM killer steps in. 65536 is a /16, which
// is already far more than a sweep at these timeouts can finish usefully.
const DefaultMaxHosts = 65536

// Host is one address's worth of findings for a single sweep.
type Host struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname,omitempty"`
	NameSrc  string `json:"name_src,omitempty"` // nb | mdns | dns | ptr? (unconfirmed PTR)
	MAC      string `json:"mac,omitempty"`
	// Vendor is who the MAC's prefix is registered to (IEEE), "randomized" for
	// a private address, or empty when unknown.
	Vendor    string        `json:"vendor,omitempty"`
	Alive     bool          `json:"alive"`
	ICMP      bool          `json:"icmp"`
	RTT       time.Duration `json:"rtt_ns"`
	Loss      float64       `json:"loss"`
	OpenPorts []int         `json:"open_ports"`
	Flags     []string      `json:"flags"` // anomalies, e.g. "no-icmp", "multi-ip"
	// Role is what this address is to the machine narc ran on: RoleSelf,
	// RoleGateway, or empty. Not an anomaly, so not a flag.
	Role string `json:"role,omitempty"`
}

// The roles a swept address can have. In a list of forty devices these are
// the two a reader orients by, and the table never said which they were.
const (
	RoleSelf    = "self"
	RoleGateway = "gateway"
)

// MarkGateway gives the gateway's row its role. The gateway comes from the
// routing table, which this package does not read.
func MarkGateway(hosts []Host, gateway string) {
	for i := range hosts {
		if gateway != "" && hosts[i].IP == gateway && hosts[i].Role == "" {
			hosts[i].Role = RoleGateway
		}
	}
}

// localMACs maps each address this machine holds to the MAC of the interface
// it is on. The neighbour table never lists the machine's own addresses, so
// its own row had no MAC and no vendor (SCAN-02).
func localMACs() map[string]string {
	out := map[string]string{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				out[n.IP.String()] = ifi.HardwareAddr.String()
			}
		}
	}
	return out
}

// Options tunes a sweep.
type Options struct {
	Ports        []int
	Concurrency  int
	Ping         bool // probe ICMP at all (orthogonal to Privileged)
	PingCount    int
	Timeout      time.Duration
	Privileged   bool   // raw-socket ICMP (needs root) vs. unprivileged UDP echo
	ResolveNames bool   // NetBIOS + mDNS + forward-confirmed PTR
	Resolver     string // DNS server for PTR (empty = system resolver)
	MaxHosts     int    // refuse a prefix covering more than this (0 = DefaultMaxHosts)
}

// DefaultOptions returns sane field-use defaults.
func DefaultOptions() Options {
	return Options{
		Ports:        DefaultPorts,
		Concurrency:  50,
		Ping:         true,
		PingCount:    2,
		Timeout:      700 * time.Millisecond,
		Privileged:   true,
		ResolveNames: true,
		MaxHosts:     DefaultMaxHosts,
	}
}

// resolver returns the net.Resolver to use for PTR lookups: the system one, or
// a custom one pointed at Options.Resolver to bypass a lying local/router DNS.
func (o Options) resolver() *net.Resolver {
	if o.Resolver == "" {
		return net.DefaultResolver
	}
	server := o.Resolver
	timeout := o.Timeout
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
		},
	}
}

// ExpandCIDR turns "10.0.0.0/24" (or a single IP) into the list of host
// addresses to probe, dropping network/broadcast for IPv4 blocks /30 or larger.
//
// maxHosts bounds the result (0 = DefaultMaxHosts). The size is derived from the
// prefix length *before* anything is allocated, so a fat-fingered /8 or an IPv6
// /64 is rejected instantly instead of being discovered by iterating into an
// out-of-memory kill.
func ExpandCIDR(cidr string, maxHosts int) ([]net.IP, error) {
	if maxHosts <= 0 {
		maxHosts = DefaultMaxHosts
	}
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		if single := net.ParseIP(cidr); single != nil {
			return []net.IP{single}, nil
		}
		return nil, err
	}

	n, err := prefixHosts(ipnet, maxHosts)
	if err != nil {
		return nil, err
	}

	ips := make([]net.IP, 0, n)
	for i := dupIP(ip.Mask(ipnet.Mask)); ipnet.Contains(i); incIP(i) {
		ips = append(ips, dupIP(i))
	}
	if ones, bits := ipnet.Mask.Size(); bits == 32 && bits-ones >= 2 && len(ips) >= 2 {
		ips = ips[1 : len(ips)-1] // strip .0 network and broadcast
	}
	return ips, nil
}

// prefixHosts returns how many addresses a prefix covers, refusing anything
// above maxHosts. It works from the mask alone and never counts, so rejecting a
// /0 costs exactly as little as rejecting a /24.
func prefixHosts(ipnet *net.IPNet, maxHosts int) (int, error) {
	ones, bits := ipnet.Mask.Size()
	if bits == 0 {
		return 0, fmt.Errorf("%s: not a canonical CIDR mask", ipnet)
	}
	hostBits := bits - ones
	// Bound the exponent before shifting: 1<<64 overflows, and anything past a
	// /1 of IPv4 space is nonsense for a sweep either way.
	if hostBits > 31 || 1<<uint(hostBits) > maxHosts {
		return 0, fmt.Errorf(
			"%s covers %s addresses, above the %d-host limit — narrow the prefix (a /%d fits) or raise --max-hosts",
			ipnet, countStr(hostBits), maxHosts, bits-hostBitsFor(maxHosts))
	}
	return 1 << uint(hostBits), nil
}

// countStr renders 2^hostBits without overflowing for wide IPv6 prefixes.
func countStr(hostBits int) string {
	if hostBits >= 63 {
		return "2^" + strconv.Itoa(hostBits)
	}
	return strconv.FormatUint(1<<uint(hostBits), 10)
}

// hostBitsFor is the widest host-bit count that still fits under maxHosts, used
// to suggest a concrete prefix length in the error above.
func hostBitsFor(maxHosts int) int {
	n := 0
	for n < 31 && 1<<uint(n+1) <= maxHosts {
		n++
	}
	return n
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func dupIP(ip net.IP) net.IP {
	d := make(net.IP, len(ip))
	copy(d, ip)
	return d
}

// Scanner runs a streaming sweep over a fixed set of addresses.
type Scanner struct {
	IPs  []net.IP
	Opts Options

	unsent unsentProbes
}

// Err says why the sweep is not an answer, once Run's channel is closed: this
// machine could not send every probe, so a host that is missing may be there.
func (s *Scanner) Err() error { return s.unsent.err() }

// unsentProbes counts what went wrong on this side. "No answer" and "could not
// ask" used to be the same empty table: with too few file descriptors, a full
// network was reported as an empty one, exit 0 (F105).
type unsentProbes struct {
	mu    sync.Mutex
	n     int
	first error
	bug   error
}

// broke keeps the first host that narc itself failed on, so the sweep says that
// one is missing.
func (u *unsentProbes) broke(ip net.IP, p any) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.bug == nil {
		u.bug = fmt.Errorf("narc failed on %s, which is missing here (%v) — "+
			"please report this: https://github.com/Andrea-Hasanllari/narc/issues", ip, p)
	}
}

func (u *unsentProbes) note(err error) {
	local := NotSent(err)
	if local == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.n++; u.first == nil {
		u.first = local
	}
}

// NotSent returns the reason in err when this machine had no means to send the
// probe (no free file descriptor, buffer or source port), and nil otherwise. A
// probe that never left says nothing about the other end.
func NotSent(err error) error {
	for _, local := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, syscall.EADDRNOTAVAIL} {
		if errors.Is(err, local) {
			return local
		}
	}
	return nil
}

// CanSend opens a socket, sends nothing, and says why if there is none to be
// had. It is for a failed name lookup: Go reports that as "no such host" also
// when it had no file descriptor to ask with (F135).
func CanSend() error {
	c, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return NotSent(err)
	}
	c.Close()
	return nil
}

func (u *unsentProbes) err() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.bug != nil {
		return u.bug
	}
	if u.n == 0 {
		return nil
	}
	return fmt.Errorf("%s could not be sent from this machine (%w), so hosts may be missing — lower -c, or raise the limit: ulimit -n 4096",
		words.Count(u.n, "probe"), u.first)
}

// What one host needs besides its port probes (a ping, three name lookups), and
// what the rest of narc keeps open.
const (
	filesPerHost = 6
	filesForNarc = 32
)

// budget fits a sweep into limit open files: how many hosts at a time, and how
// many port probes at a time over all of them.
func budget(concurrency, limit int) (hosts, dials int) {
	free := max(limit-filesForNarc, 2*filesPerHost)
	hosts = min(max(concurrency, 1), free/(2*filesPerHost))
	return hosts, free - hosts*filesPerHost
}

// New builds a Scanner for a CIDR/IP with the given options. It fails fast on a
// prefix wider than opts.MaxHosts, before allocating anything.
func New(cidr string, opts Options) (*Scanner, error) {
	ips, err := ExpandCIDR(cidr, opts.MaxHosts)
	if err != nil {
		return nil, err
	}
	return &Scanner{IPs: ips, Opts: opts}, nil
}

// Run probes every address concurrently and streams results as they complete.
// The channel is closed when the sweep finishes or ctx is cancelled.
func (s *Scanner) Run(ctx context.Context) <-chan Host {
	out := make(chan Host)
	go func() {
		defer close(out)
		hosts, dials := budget(s.Opts.Concurrency, openFileLimit())
		sem, slots := make(chan struct{}, hosts), make(chan struct{}, dials)
		var wg sync.WaitGroup
		for _, ip := range s.IPs {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func(ip net.IP) {
				defer wg.Done()
				defer func() { <-sem }()
				defer func() {
					if p := recover(); p != nil {
						s.unsent.broke(ip, p)
					}
				}()
				h := probeHost(ctx, ip.String(), s.Opts, slots, &s.unsent)
				select {
				case out <- h:
				case <-ctx.Done():
				}
			}(ip)
		}
		wg.Wait()
	}()
	return out
}

// probeHost asks one address everything. Each port probe takes a slot, because
// that is what runs out first; what this machine could not send goes to unsent.
func probeHost(ctx context.Context, ip string, o Options, slots chan struct{}, unsent *unsentProbes) Host {
	h := Host{IP: ip, Loss: 100}

	// ICMP and the TCP port sweep are independent, so run them concurrently: a
	// silent host then costs one probe timeout instead of two. Name resolution
	// deliberately does *not* join them — it's gated on liveness below so that
	// dead addresses don't each pay for three more probes.
	var (
		wg     group.Group
		icmpOK bool
		rtt    time.Duration
		loss   = 100.0
		ports  []int
	)
	if o.Ping {
		wg.Go(func() {
			var err error
			icmpOK, rtt, loss, err = pingHost(ctx, ip, o)
			unsent.note(err)
		})
	}
	wg.Go(func() { ports = tcpProbe(ctx, ip, o.Ports, o.Timeout, slots, unsent) })
	wg.Wait()

	if icmpOK {
		h.ICMP, h.Alive, h.RTT, h.Loss = true, true, rtt, loss
	}
	h.OpenPorts = ports
	if len(h.OpenPorts) > 0 {
		h.Alive = true // responding on TCP even if ICMP is filtered
	}
	if h.Alive && o.ResolveNames {
		h.Hostname, h.NameSrc = resolveName(ctx, ip, o)
	}
	return h
}

// CanSendICMP reports whether narc can actually send an ICMP echo request here,
// by attempting one against loopback.
//
// Being root is not sufficient and must not be assumed: inside a rootless
// container euid 0 holds only a *namespaced* CAP_NET_RAW, so raw sockets still
// fail. Inferring the capability from the uid makes every unanswered probe look
// like a dead host — which is the false-positive that gets a diagnostic tool
// uninstalled. Callers use this to tell "couldn't ask" from "no answer".
func CanSendICMP(privileged bool) error {
	p, err := probing.NewPinger("127.0.0.1")
	if err != nil {
		return err
	}
	p.Count = 1
	p.Timeout = 300 * time.Millisecond
	p.Interval = 100 * time.Millisecond
	p.SetPrivileged(privileged)
	return p.Run()
}

func pingHost(ctx context.Context, ip string, o Options) (alive bool, rtt time.Duration, loss float64, err error) {
	p, err := probing.NewPinger(ip)
	if err != nil {
		return false, 0, 100, err
	}
	count := o.PingCount
	if count < 1 {
		count = 1
	}
	p.Count = count
	p.Timeout = o.Timeout
	// pro-bing's default Interval is 1s, which silently discarded every packet
	// after the first: with Timeout=700ms the second was scheduled past the
	// deadline, so PingCount was a fiction and Loss could only ever be 0 or 100.
	// Space them so Count packets actually fit inside Timeout.
	p.Interval = o.Timeout / time.Duration(count+1)
	p.SetPrivileged(o.Privileged)
	// RunWithContext so cancelling a sweep (q) also stops in-flight pings.
	if err := p.RunWithContext(ctx); err != nil {
		return false, 0, 100, err
	}
	st := p.Statistics()
	if st.PacketsRecv > 0 {
		return true, st.AvgRtt, st.PacketLoss, nil
	}
	return false, 0, 100, nil
}

func tcpProbe(ctx context.Context, ip string, ports []int, timeout time.Duration, slots chan struct{}, unsent *unsentProbes) []int {
	var (
		open []int
		mu   sync.Mutex
		wg   group.Group
	)
	d := net.Dialer{Timeout: timeout}
	for _, p := range ports {
		wg.Go(func() {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				return
			}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(p)))
			if err == nil {
				_ = c.Close()
				mu.Lock()
				open = append(open, p)
				mu.Unlock()
				return
			}
			unsent.note(err)
		})
	}
	wg.Wait()
	sort.Ints(open)
	return open
}

// FlagARPOnly marks a host narc knows about only because it answered ARP.
const FlagARPOnly = "arp-only"

// AddARPOnly appends the swept addresses that answered nothing narc sent them —
// no ping, none of the probed ports — yet answered the kernel's ARP request for
// them while the sweep was running.
//
// That is a device on the wire. To reach any on-link address the kernel must
// first resolve it, so the sweep itself asks every address on the segment "who
// has this IP", and a phone or a firewalled laptop that drops everything else
// still answers that: it has to, or it could not talk to anyone. narc used to
// read those answers only to decorate hosts it had already found, and so
// reported fewer devices than the ARP cache it was reading from proved were
// there.
//
// Only an answer newer than the sweep counts. An older entry says the device
// was here at some point, which is not the claim a sweep makes. Call before
// Finalize, with the time the sweep started.
func AddARPOnly(hosts []Host, swept []net.IP, started time.Time) []Host {
	fresh := confirmedNeighbors(time.Since(started) + time.Second)
	if len(fresh) == 0 {
		return hosts
	}
	have := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if h.Alive {
			have[h.IP] = true
		}
	}
	for _, ip := range swept {
		key := ip.String()
		if _, ok := fresh[key]; ok && !have[key] {
			hosts = append(hosts, Host{IP: key, Alive: true, Loss: 100})
		}
	}
	return hosts
}

// Finalize enriches hosts with MAC addresses from the neighbor table and
// computes per-host anomaly flags. Call once after a sweep completes.
//
// The neighbor table is OS-specific (see neigh_*.go). Where it's unavailable
// every MAC is empty, which also means the "multi-ip" flag can never fire —
// report NeighborSupport to the user rather than letting that read as a finding.
func Finalize(hosts []Host) {
	arp := neighborTable()
	local := localMACs()
	macToIPs := map[string][]string{}
	for i := range hosts {
		if mac, ok := arp[hosts[i].IP]; ok {
			hosts[i].MAC = mac
			macToIPs[mac] = append(macToIPs[mac], hosts[i].IP)
		}
		if mac, ok := local[hosts[i].IP]; ok {
			hosts[i].Role = RoleSelf
			if hosts[i].MAC == "" {
				hosts[i].MAC = mac // not counted for multi-ip: that is about other devices
			}
		}
		hosts[i].Vendor = oui.Vendor(hosts[i].MAC)
	}
	for i := range hosts {
		h := &hosts[i]
		h.Flags = nil
		if h.Alive && !h.ICMP && len(h.OpenPorts) > 0 {
			h.Flags = append(h.Flags, "no-icmp") // firewall/host filtering pings
		}
		if h.Alive && !h.ICMP && len(h.OpenPorts) == 0 {
			// The only way to be alive with neither is AddARPOnly.
			h.Flags = append(h.Flags, FlagARPOnly)
		}
		if h.MAC != "" && len(macToIPs[h.MAC]) > 1 {
			h.Flags = append(h.Flags, "multi-ip") // same MAC on several IPs (gateway/proxy-arp/dup)
		}
	}
}

// AnsweredARP reports whether ip answered an ARP (or NDP) request within the
// last maxAge, and with which MAC. It reads the kernel's neighbour table, so it
// sees the resolution the kernel did on narc's behalf whenever narc sent
// anything to an on-link address.
//
// The answer separates two failures that look identical from above: a device
// that is on the wire but drops everything narc sends, and an address nothing
// on the segment claims at all.
func AnsweredARP(ip string, maxAge time.Duration) (mac string, ok bool) {
	mac, ok = confirmedNeighbors(maxAge)[ip]
	return mac, ok
}
