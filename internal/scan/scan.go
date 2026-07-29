// Package scan is narc's L2/L3 sweep engine: it fans ICMP, TCP and DNS probes
// across a CIDR in parallel and enriches the result with the kernel neighbor
// (ARP) table, then flags anomalies.
package scan

import (
	"context"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	probing "github.com/prometheus-community/pro-bing"
)

// DefaultPorts is the "is anything listening" probe set: ssh, http(s), smb,
// rdp, mysql, postgres, mssql, http-alt, telnet.
var DefaultPorts = []int{22, 80, 443, 445, 3389, 3306, 5432, 1433, 8080, 23}

// Host is one address's worth of findings for a single sweep.
type Host struct {
	IP        string        `json:"ip"`
	Hostname  string        `json:"hostname,omitempty"`
	NameSrc   string        `json:"name_src,omitempty"` // nb | mdns | dns | ptr? (unconfirmed PTR)
	MAC       string        `json:"mac,omitempty"`
	Alive     bool          `json:"alive"`
	ICMP      bool          `json:"icmp"`
	RTT       time.Duration `json:"rtt_ns"`
	Loss      float64       `json:"loss"`
	OpenPorts []int         `json:"open_ports,omitempty"`
	Flags     []string      `json:"flags,omitempty"` // anomalies, e.g. "no-icmp", "multi-ip"
}

// Options tunes a sweep.
type Options struct {
	Ports        []int
	Concurrency  int
	PingCount    int
	Timeout      time.Duration
	Privileged   bool   // raw-socket ICMP; narc runs as root so default true
	ResolveNames bool   // NetBIOS + mDNS + forward-confirmed PTR
	Resolver     string // DNS server for PTR (empty = system resolver)
}

// DefaultOptions returns sane field-use defaults.
func DefaultOptions() Options {
	return Options{
		Ports:        DefaultPorts,
		Concurrency:  50,
		PingCount:    2,
		Timeout:      700 * time.Millisecond,
		Privileged:   true,
		ResolveNames: true,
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
func ExpandCIDR(cidr string) ([]net.IP, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		if single := net.ParseIP(cidr); single != nil {
			return []net.IP{single}, nil
		}
		return nil, err
	}
	var ips []net.IP
	for i := dupIP(ip.Mask(ipnet.Mask)); ipnet.Contains(i); incIP(i) {
		ips = append(ips, dupIP(i))
	}
	if ones, bits := ipnet.Mask.Size(); bits == 32 && bits-ones >= 2 && len(ips) >= 2 {
		ips = ips[1 : len(ips)-1] // strip .0 network and broadcast
	}
	return ips, nil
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
}

// New builds a Scanner for a CIDR/IP with the given options.
func New(cidr string, opts Options) (*Scanner, error) {
	ips, err := ExpandCIDR(cidr)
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
		sem := make(chan struct{}, s.Opts.Concurrency)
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
				h := probeHost(ctx, ip.String(), s.Opts)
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

func probeHost(ctx context.Context, ip string, o Options) Host {
	h := Host{IP: ip, Loss: 100}
	if recv, rtt, loss := pingHost(ip, o); recv {
		h.ICMP, h.Alive, h.RTT, h.Loss = true, true, rtt, loss
	}
	h.OpenPorts = tcpProbe(ctx, ip, o.Ports, o.Timeout)
	if len(h.OpenPorts) > 0 {
		h.Alive = true // responding on TCP even if ICMP is filtered
	}
	if h.Alive && o.ResolveNames {
		h.Hostname, h.NameSrc = resolveName(ctx, ip, o)
	}
	return h
}

func pingHost(ip string, o Options) (bool, time.Duration, float64) {
	p, err := probing.NewPinger(ip)
	if err != nil {
		return false, 0, 100
	}
	p.Count = o.PingCount
	p.Timeout = o.Timeout
	p.SetPrivileged(o.Privileged)
	if err := p.Run(); err != nil {
		return false, 0, 100
	}
	st := p.Statistics()
	if st.PacketsRecv > 0 {
		return true, st.AvgRtt, st.PacketLoss
	}
	return false, 0, 100
}

func tcpProbe(ctx context.Context, ip string, ports []int, timeout time.Duration) []int {
	var (
		open []int
		mu   sync.Mutex
		wg   sync.WaitGroup
	)
	d := net.Dialer{Timeout: timeout}
	for _, p := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(p)))
			if err == nil {
				_ = c.Close()
				mu.Lock()
				open = append(open, p)
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	sort.Ints(open)
	return open
}

// Finalize enriches hosts with MAC addresses from the neighbor table and
// computes per-host anomaly flags. Call once after a sweep completes.
//
// The neighbor table is OS-specific (see neigh_*.go). Where it's unavailable
// every MAC is empty, which also means the "multi-ip" flag can never fire —
// report NeighborSupport to the user rather than letting that read as a finding.
func Finalize(hosts []Host) {
	arp := neighborTable()
	macToIPs := map[string][]string{}
	for i := range hosts {
		if mac, ok := arp[hosts[i].IP]; ok {
			hosts[i].MAC = mac
			macToIPs[mac] = append(macToIPs[mac], hosts[i].IP)
		}
	}
	for i := range hosts {
		h := &hosts[i]
		h.Flags = nil
		if h.Alive && !h.ICMP && len(h.OpenPorts) > 0 {
			h.Flags = append(h.Flags, "no-icmp") // firewall/host filtering pings
		}
		if h.MAC != "" && len(macToIPs[h.MAC]) > 1 {
			h.Flags = append(h.Flags, "multi-ip") // same MAC on several IPs (gateway/proxy-arp/dup)
		}
	}
}
