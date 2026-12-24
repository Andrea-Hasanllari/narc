package doctor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/group"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// Beyond the gateway (DOC-CHK-01, DOC-CHK-02). A gateway that answers says the
// LAN is fine; it says nothing about the uplink behind it, which is where most
// home and branch-office outages actually are. And a host with an IPv6 route
// tries IPv6 first: when that route goes nowhere, every new connection stalls
// for seconds before falling back, and nothing reports an error.
//
// The probe is a TCP connect to port 443 on two anycast resolvers per family —
// unprivileged, answered by every network that reaches the internet at all,
// and not something a firewall drops while letting the web through.

var (
	upstream4 = []string{"1.1.1.1", "8.8.8.8"}
	upstream6 = []string{"2606:4700:4700::1111", "2001:4860:4860::8888"}
)

const upstreamTimeout = 1500 * time.Millisecond

// arpFresh is how old the gateway's last ARP answer may be to say anything. The
// kernel asks again only every 15 to 45 seconds while an entry is in use, so an
// answer from before narc's ping is no proof that the gateway is there now (F151).
const arpFresh = 45 * time.Second

// reach is one family's result.
type reach struct {
	tried bool          // the family was probed (for IPv6: the host has a route)
	ok    bool          // something answered
	via   string        // the address that answered first
	rtt   time.Duration // its connect time

	unsent error // nothing answered, and this machine could not send every probe
}

// probeUpstream connects to each address in parallel and keeps the fastest.
func probeUpstream(ctx context.Context, addrs []string) reach {
	r := reach{tried: true}
	var mu sync.Mutex
	var wg group.Group
	for _, a := range addrs {
		wg.Go(func() {
			d := net.Dialer{Timeout: upstreamTimeout}
			start := time.Now()
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a, "443"))
			if err != nil {
				if local := scan.NotSent(err); local != nil {
					mu.Lock()
					r.unsent = local
					mu.Unlock()
				}
				return
			}
			c.Close()
			rtt := time.Since(start)
			mu.Lock()
			if !r.ok || rtt < r.rtt {
				r.ok, r.via, r.rtt = true, a, rtt
			}
			mu.Unlock()
		})
	}
	wg.Wait()
	if r.ok {
		r.unsent = nil
	}
	return r
}

// hasRoute reports whether the kernel has a route to ip. A UDP connect picks a
// source address without sending anything, and fails when there is no route.
func hasRoute(ip string) bool {
	c, err := net.Dial("udp", net.JoinHostPort(ip, "443"))
	if err != nil {
		// No descriptor to ask with is not "no route": the probe will say so.
		local := scan.NotSent(err)
		return local != nil && !errors.Is(local, syscall.EADDRNOTAVAIL)
	}
	c.Close()
	return true
}

// gateState is what the gateway ping established.
type gateState int

const (
	gateUnknown gateState = iota // narc could not ask (no ICMP here)
	gateUp
	gateSilent
	gateNoPing // it answered ARP, so it is there, but not the ping
	gateOldARP // no ping, and its last ARP answer is older than narc's question
	gateNo4    // no IPv4 default route at all; IPv6 has one
	gateNone   // a default with no next hop (`default dev wg0`, tun, PPP, on-link): nothing to ping
)

// upstreamFacts is everything judgeUpstream needs; gathering is kept apart so
// the judging can be tested on its own.
type upstreamFacts struct {
	gateway string
	gateRTT time.Duration
	gateErr error // why the gateway could not be asked; nil: no ICMP here
	gate    gateState
	iface   string
	v4, v6  reach
	proxy   string // HTTPS_PROXY / HTTP_PROXY, when set
	tunnel4 string // "wg0 (wireguard)" when IPv4 to the internet leaves by a tunnel
}

// judgeUpstream turns the facts into findings and OK lines.
func judgeUpstream(f upstreamFacts) (findings []Finding, oks []string, skips []string) {
	// The gateway is an IPv4 address (it comes from /proc/net/route), so only
	// IPv4 traffic getting out proves it is forwarding. IPv6 leaves through a
	// different router, and working IPv6 says nothing about this one.
	switch f.gate {
	case gateNo4:
		return judgeIPv6Only(f)
	case gateNone:
		oks = append(oks, fmt.Sprintf("default route has no gateway: traffic goes straight out %s, so there is no next hop to ping", f.iface))
	case gateUp:
		oks = append(oks, fmt.Sprintf("gateway %s reachable, %s", f.gateway, FineRTT(f.gateRTT)))
	case gateUnknown:
		switch {
		case f.v4.ok:
		case f.gateErr != nil:
			skips = append(skips, fmt.Sprintf("gateway %s: this machine could not ask it (%v)", f.gateway, f.gateErr))
		default:
			skips = append(skips, fmt.Sprintf("gateway %s: narc can't send ICMP here, so an unanswered probe means nothing (`narc caps`)", f.gateway))
		}
	case gateNoPing:
		// Many routers ignore ping. Whatever is wrong is beyond this one, and
		// it was CRITICAL "gateway is not answering" on every network without
		// direct internet (F120).
		oks = append(oks, fmt.Sprintf("gateway %s is there (it answers ARP) and ignores ping", f.gateway))
	case gateOldARP:
		if f.v4.ok {
			oks = append(oks, fmt.Sprintf("gateway %s ignores ping, but traffic flows through it", f.gateway))
			break
		}
		skips = append(skips, fmt.Sprintf("gateway %s: it does not answer ping, and its last ARP answer is from up to %d s ago, "+
			"so narc can't tell if it is still there", f.gateway, int(arpFresh.Seconds())))
	case gateSilent:
		switch {
		case f.v4.ok:
			// Traffic is flowing through it, so it is up and ignoring ping.
			// Calling this critical was the false alarm doctor exists to avoid.
			oks = append(oks, fmt.Sprintf("gateway %s ignores ping, but traffic flows through it", f.gateway))
		case f.v6.ok:
			findings = append(findings, NewFinding(Warning, "route",
				fmt.Sprintf("IPv4 is down at the gateway (%s is silent and nothing beyond it answers); only IPv6 gets out", f.gateway),
				"anything IPv4-only is unreachable from here — check the link, then the gateway: ip link; ping "+f.gateway,
			).WithDetail("via %s; IPv6 reached %s in %s", f.iface, f.v6.via, roundMs(f.v6.rtt)))
			return findings, oks, skips
		case f.v4.unsent != nil:
			skips = append(skips, fmt.Sprintf("gateway %s does not answer ping; narc could not find out if traffic gets through it", f.gateway))
		default:
			findings = append(findings, NewFinding(Critical, "route",
				fmt.Sprintf("gateway %s is not answering ICMP", f.gateway),
				"check the link, then the gateway itself: ip link; ping "+f.gateway,
			).WithDetail("via %s, and nothing beyond it answers either", f.iface))
			return findings, oks, skips // everything below is downstream of this
		}
	}

	switch {
	case f.v4.ok:
		oks = append(oks, fmt.Sprintf("internet reachable over IPv4 (%s in %s)", f.v4.via, roundMs(f.v4.rtt)))
	case f.v4.unsent != nil:
		skips = append(skips, fmt.Sprintf("internet over IPv4: this machine could not open the connections to test it (%v)", f.v4.unsent))
	case f.v4.tried && f.tunnel4 != "":
		// The router is not on this path: IPv4 leaves by the VPN, so a silent
		// internet is the tunnel's far end, not the uplink.
		sev, also := Critical, ""
		if f.v6.ok {
			sev, also = Warning, "; IPv6 still gets out, outside it"
		}
		findings = append(findings, NewFinding(sev, "route",
			fmt.Sprintf("IPv4 goes into %s and nothing comes back%s", f.tunnel4, also),
			"the tunnel is up locally but not carrying traffic — check its handshake (wg show, or the VPN client's status) and reconnect").
			WithDetail("%s did not answer on tcp/443 in %s", strings.Join(upstream4, ", "), upstreamTimeout))
	case f.v4.tried && f.v6.ok:
		findings = append(findings, NewFinding(Warning, "route",
			"IPv4 beyond the gateway is down; only IPv6 gets out",
			"anything IPv4-only is unreachable from here — check the router's IPv4 uplink (or the ISP's DS-Lite/CGNAT)",
		).WithDetail("%s did not answer on tcp/443 in %s", strings.Join(upstream4, ", "), upstreamTimeout))
	case f.v4.tried:
		title := "nothing beyond the gateway answers — the LAN is fine, the uplink is not"
		if f.gate == gateOldARP {
			title = fmt.Sprintf("nothing beyond the gateway answers, and gateway %s itself may be gone", f.gateway)
		} else if f.gate == gateNoPing {
			title = "nothing beyond the gateway answers"
		} else if f.gate != gateUp {
			title = "nothing beyond this host's network answers"
		}
		sev, remedy := Warning, "check the router's WAN/uplink status, then the ISP; `narc path 1.1.1.1` shows where packets stop"
		if f.gate == gateOldARP {
			remedy = fmt.Sprintf("start with the gateway: ping %s, then ip neigh show %s; FAILED or INCOMPLETE there means that it is "+
				"gone, REACHABLE that it is up and its WAN is the place to look", f.gateway, f.gateway)
		}
		if f.proxy != "" {
			// Direct connections being refused is the design on a proxied
			// network, not an outage.
			sev = Info
			remedy = "this host is configured for a proxy (" + f.proxy + "), so direct connections may be blocked by design — test through the proxy"
		}
		findings = append(findings, NewFinding(sev, "route", title, remedy).
			WithDetail("%s did not answer on tcp/443 in %s. if this network is meant to be offline (a lab, an OT cell), ignore this",
				strings.Join(upstream4, ", "), upstreamTimeout))
	}

	switch {
	case !f.v6.tried:
		// No IPv6 route: applications don't try it, so it cannot stall them.
	case f.v6.ok:
		oks = append(oks, fmt.Sprintf("IPv6 works (%s in %s)", f.v6.via, roundMs(f.v6.rtt)))
	case f.v6.unsent != nil:
		skips = append(skips, unsentIPv6(f.v6.unsent))
	case f.v4.ok:
		iface := f.iface
		if iface == "" {
			iface = "<iface>"
		}
		findings = append(findings, NewFinding(Warning, "route",
			"IPv6 is routed here and broken — applications try it first and stall before falling back to IPv4",
			fmt.Sprintf("fix IPv6 on the router (or the advertisements it sends); until then stop using it here: sysctl -w net.ipv6.conf.%s.disable_ipv6=1", iface),
		).WithDetail("this host has an IPv6 route, but %s did not answer on tcp/443 in %s; IPv4 did",
			strings.Join(upstream6, ", "), upstreamTimeout))
	}
	return findings, oks, skips
}

// judgeIPv6Only is for a host whose only default route is IPv6. That is a
// network built that way, or one where IPv4's DHCP failed, and from here the two
// look the same.
func judgeIPv6Only(f upstreamFacts) (findings []Finding, oks []string, skips []string) {
	findings = append(findings, NewFinding(Info, "route",
		"no IPv4 default route — the only way out of this host is IPv6",
		"fine if the network is IPv6-only; if it should have IPv4, DHCP did not deliver: ip -4 addr show "+f.iface+"; ip -4 route"))
	if f.v6.ok {
		return findings, []string{fmt.Sprintf("IPv6 works (%s in %s)", f.v6.via, roundMs(f.v6.rtt))}, nil
	}
	if f.v6.unsent != nil {
		return findings, nil, []string{unsentIPv6(f.v6.unsent)}
	}
	sev, remedy := Warning, "check the router's IPv6 uplink, then the ISP: ip -6 route; ping -6 "+upstream6[0]
	if f.proxy != "" {
		sev = Info
		remedy = "this host is configured for a proxy (" + f.proxy + "), so direct connections may be blocked by design — test through the proxy"
	}
	findings = append(findings, NewFinding(sev, "route",
		"nothing beyond this host's network answers over IPv6, its only way out", remedy).
		WithDetail("%s did not answer on tcp/443 in %s. if this network is meant to be offline (a lab, an OT cell), ignore this",
			strings.Join(upstream6, ", "), upstreamTimeout))
	return findings, nil, nil
}

func unsentIPv6(err error) string {
	return fmt.Sprintf("internet over IPv6: this machine could not open the connections to test it (%v)", err)
}

func roundMs(d time.Duration) string {
	if d >= 10*time.Millisecond {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(100 * time.Microsecond).String()
}

func proxyEnv() string {
	var set []string
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		if os.Getenv(k) != "" {
			set = append(set, k)
		}
	}
	sort.Strings(set)
	return strings.Join(set, ", ")
}

// FineRTT rounds a LAN-scale time to 100µs, and never to "0s": a loopback or
// same-switch reply is faster than the unit, not instant, and "0s" reads as
// "nothing was measured".
func FineRTT(d time.Duration) string {
	r := d.Round(100 * time.Microsecond)
	if r == 0 && d > 0 {
		return "<100µs"
	}
	return r.String()
}
