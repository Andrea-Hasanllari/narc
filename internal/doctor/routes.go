package doctor

import (
	"context"
	"fmt"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
)

// Route sanity (DOC-CHK-07). The gateway check asks "does the default route
// work"; this one asks "is it the route you think it is". Three faults hide
// there, and none of them shows up as an error anywhere:
//
//   - two default routes with the same metric, on different interfaces — the
//     one that carries traffic is whichever was added first, so it changes on
//     reconnect;
//   - a VPN that captures IPv4 while IPv6 still leaves by the LAN, around it;
//   - an egress MTU below what the link should carry.
//
// The egress interface is the kernel's answer, not a reading of the main
// table: a UDP "connect" to a public address picks a source address the way a
// real connection would, policy rules included. wg-quick and Tailscale route
// through their own tables, which /proc/net/route does not show at all.

// sysNet is where interface attributes are read; tests point it elsewhere.
var sysNet = "/sys/class/net"

// defRoute is one default route from the main table.
type defRoute struct {
	iface, gw string
	metric    int
}

// DefaultIfaces lists the interfaces that have a default route, IPv4 or IPv6. It
// is nil when narc can't tell, and empty when there is none.
func DefaultIfaces() []string {
	if ok, _ := RouteSupport(); !ok {
		return nil
	}
	out := []string{}
	for _, d := range append(defaultRoutes4(), defaultRoutes6()...) {
		if !slices.Contains(out, d.iface) {
			out = append(out, d.iface)
		}
	}
	return out
}

// pickDefault is the route the kernel uses: the lowest metric, the first
// listed on a tie.
func pickDefault(routes []defRoute) (iface, gateway string, ok bool) {
	best := -1
	for i, r := range routes {
		if best < 0 || r.metric < routes[best].metric {
			best = i
		}
	}
	if best < 0 {
		return "", "", false
	}
	return routes[best].iface, routes[best].gw, true
}

// egress is the interface the kernel would use to reach the internet.
type egress struct {
	iface string
	kind  string // "" for a LAN interface, else "wireguard", "tun", "ppp", "tunnel"
	mtu   int
}

type routeFacts struct {
	defaults []defRoute
	v4, v6   egress // empty iface: no route for that family
}

func checkRoutes(_ context.Context, r *Report, _ Options) {
	f := routeFacts{defaults: defaultRoutes4()}
	f.v4 = egressFor("udp4", upstream4[0])
	f.v6 = egressFor("udp6", upstream6[0])
	if f.v4.iface == "" && f.v6.iface == "" {
		return // no route at all: the gateway check already says so
	}
	finds, oks := judgeRoutes(f)
	r.add(finds...)
	for _, s := range oks {
		r.ok("%s", s)
	}
}

func judgeRoutes(f routeFacts) (finds []Finding, oks []string) {
	// Same metric, different interfaces.
	byMetric := map[int][]defRoute{}
	for _, d := range f.defaults {
		byMetric[d.metric] = append(byMetric[d.metric], d)
	}
	metrics := make([]int, 0, len(byMetric))
	for m := range byMetric {
		metrics = append(metrics, m)
	}
	sort.Ints(metrics)
	for _, m := range metrics {
		ds := byMetric[m]
		ifaces := map[string]bool{}
		for _, d := range ds {
			ifaces[d.iface] = true
		}
		if len(ifaces) < 2 {
			continue
		}
		var list []string
		for _, d := range ds {
			if d.gw != "" {
				list = append(list, d.iface+" via "+d.gw)
			} else {
				list = append(list, d.iface)
			}
		}
		finds = append(finds, NewFinding(Warning, "route",
			fmt.Sprintf("%d default routes with the same metric (%d): %s", len(ds), m, strings.Join(list, ", ")),
			"give them different metrics so the choice is deliberate — "+
				"nmcli connection modify <conn> ipv4.route-metric <n>, or `metric` in the interface's config").
			WithDetail("the kernel uses whichever was added first, so traffic switches interface when one of them reconnects"))
	}

	// A VPN on IPv4 that IPv6 goes around.
	if f.v4.kind != "" && f.v6.iface != "" && f.v6.kind == "" {
		finds = append(finds, NewFinding(Warning, "route",
			fmt.Sprintf("IPv4 goes through %s (%s), but IPv6 leaves by %s — around it", f.v4.iface, f.v4.kind, f.v6.iface),
			"route ::/0 into the tunnel as well (AllowedIPs = ::/0 for WireGuard), or turn IPv6 off on "+f.v6.iface+" while it is up").
			WithDetail("dual-stacked sites are reached over IPv6 first, so most traffic to them is not in the VPN at all"))
	}

	for _, e := range []struct {
		fam string
		eg  egress
	}{{"IPv4", f.v4}, {"IPv6", f.v6}} {
		if e.eg.iface == "" {
			continue
		}
		if e.fam == "IPv6" && e.eg.iface == f.v4.iface {
			continue // said once, on the IPv4 line
		}
		if fd, ok := judgeMTU(e.eg, e.fam); ok {
			finds = append(finds, fd)
			continue
		}
		what := e.eg.iface
		if e.eg.kind != "" {
			what += " (" + e.eg.kind + ")"
		}
		line := fmt.Sprintf("%s to the internet leaves by %s, MTU %d", e.fam, what, e.eg.mtu)
		if e.fam == "IPv4" && f.v6.iface == f.v4.iface {
			line = fmt.Sprintf("traffic to the internet leaves by %s, MTU %d", what, e.eg.mtu)
		}
		oks = append(oks, line)
	}
	return finds, oks
}

// judgeMTU reports an egress MTU that is wrong for the interface. A tunnel's
// MTU is smaller by design (WireGuard 1420, PPPoE 1492) and is not a finding.
func judgeMTU(e egress, fam string) (Finding, bool) {
	if e.mtu <= 0 {
		return Finding{}, false
	}
	if fam == "IPv6" && e.mtu < 1280 {
		return NewFinding(Critical, "route",
			fmt.Sprintf("%s has MTU %d, below the 1280 IPv6 requires — IPv6 cannot work on it", e.iface, e.mtu),
			fmt.Sprintf("raise it: ip link set %s mtu 1280 (or more), and fix whatever configured it", e.iface)), true
	}
	if e.kind == "" && e.mtu < 1500 {
		return NewFinding(Info, "route",
			fmt.Sprintf("%s carries your %s with MTU %d — a LAN interface is normally 1500", e.iface, fam, e.mtu),
			fmt.Sprintf("if that was not set on purpose (PPPoE on this host, a provider that asks for it), set it back: "+
				"ip link set %s mtu 1500. If large downloads stall, check the path: narc path <host>", e.iface)), true
	}
	return Finding{}, false
}

// egressFor asks the kernel which interface a packet to addr would leave by.
// The UDP "connect" sends nothing.
func egressFor(network, addr string) egress {
	c, err := net.Dial(network, net.JoinHostPort(addr, "53"))
	if err != nil {
		return egress{}
	}
	src := c.LocalAddr().(*net.UDPAddr).IP
	c.Close()
	ifs, err := net.Interfaces()
	if err != nil {
		return egress{}
	}
	for _, ifi := range ifs {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(src) {
				return egress{iface: ifi.Name, kind: ifaceKind(ifi), mtu: ifi.MTU}
			}
		}
	}
	return egress{}
}

// ifaceKind names a tunnel interface, or returns "" for a LAN one. It reads
// sysfs — DEVTYPE from uevent where the driver sets one, otherwise the ARPHRD
// type — and falls back to the interface flags where sysfs is not this
// namespace's (a container that mounts the host's /sys).
//
// ARPHRD 1 is Ethernet, which Wi-Fi, bridges, VLANs and *tap* devices all
// report: a tap carries Ethernet frames and is how rootless containers and
// VMs reach the LAN, so it is not a tunnel here. A tun (65534, no frames) is.
func ifaceKind(ifi net.Interface) string {
	if b, err := os.ReadFile(sysNet + "/" + ifi.Name + "/uevent"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.TrimPrefix(l, "DEVTYPE=") == "wireguard" {
				return "wireguard"
			}
		}
	}
	if b, err := os.ReadFile(sysNet + "/" + ifi.Name + "/type"); err == nil {
		switch strings.TrimSpace(string(b)) {
		case "1", "772": // Ethernet (incl. tap), loopback
			return ""
		case "512":
			return "ppp"
		case "65534":
			if _, err := os.Stat(sysNet + "/" + ifi.Name + "/tun_flags"); err == nil {
				return "tun"
			}
			return "tunnel"
		default:
			return "tunnel"
		}
	}
	if ifi.Flags&net.FlagPointToPoint != 0 || (len(ifi.HardwareAddr) == 0 && ifi.Flags&net.FlagLoopback == 0) {
		return "tunnel"
	}
	return ""
}
