//go:build linux

package doctor

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// defaultRoute returns the interface and gateway of the lowest-metric IPv4
// default route. The gateway is "" for a point-to-point default (`default dev
// wg0`, a tun, PPP): the route exists, there is just no next hop to name.
func defaultRoute() (iface, gateway string, ok bool) {
	return pickDefault(defaultRoutes4())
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

// decodeLEHexIP turns "0102A8C0" into "192.168.2.1".
func decodeLEHexIP(s string) (string, bool) {
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil || v == 0 {
		return "", false
	}
	ip := make(net.IP, 4)
	binary.LittleEndian.PutUint32(ip, uint32(v))
	return ip.String(), true
}

// RouteSupport reports whether this build can find the default route, and how.
func RouteSupport() (bool, string) {
	return true, "kernel routing table (/proc/net/route)"
}

// defaultRoutes4 lists every IPv4 default route in the main table, including
// the gatewayless ones a point-to-point tunnel installs.
func defaultRoutes4() []defRoute {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil
	}
	return parseDefaultRoutes4(string(data))
}

// defaultRoutes6 lists every IPv6 default route.
func defaultRoutes6() []defRoute {
	data, err := os.ReadFile("/proc/net/ipv6_route")
	if err != nil {
		return nil
	}
	return parseDefaultRoutes6(string(data))
}

// parseDefaultRoutes6 reads /proc/net/ipv6_route's text. Columns are:
// destination, its length, source, its length, next hop, metric, references,
// use, flags and interface, all in hex but the last.
func parseDefaultRoutes6(data string) []defRoute {
	const rtfUp, rtfReject = 0x1, 0x200
	var out []defRoute
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || strings.Trim(f[0], "0") != "" || f[1] != "00" {
			continue
		}
		flags, err1 := strconv.ParseUint(f[8], 16, 32)
		metric, err2 := strconv.ParseUint(f[5], 16, 32)
		hop, err3 := hex.DecodeString(f[4])
		if err1 != nil || err2 != nil || err3 != nil || len(hop) != net.IPv6len || flags&rtfUp == 0 || flags&rtfReject != 0 {
			continue
		}
		gw := ""
		if ip := net.IP(hop); !ip.IsUnspecified() {
			gw = ip.String()
		}
		out = append(out, defRoute{iface: f[9], gw: gw, metric: int(metric)})
	}
	return out
}

// parseDefaultRoutes4 reads /proc/net/route's text.
//
// Columns are: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
// A Destination and Mask of all-zeroes is a default route, and the addresses
// are little-endian hex the same way /proc/net/tcp writes them.
func parseDefaultRoutes4(data string) []defRoute {
	var out []defRoute
	for i, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, _ := strconv.ParseUint(f[3], 16, 32)
		if flags&0x1 == 0 { // RTF_UP
			continue
		}
		metric, err := strconv.Atoi(f[6])
		if err != nil {
			continue
		}
		gw, _ := decodeLEHexIP(f[2]) // "" for a point-to-point default
		out = append(out, defRoute{iface: f[0], gw: gw, metric: metric})
	}
	return out
}

// OnLinkRoutes lists the IPv4 prefixes the main table sends straight out iface
// with no gateway: the interface's own subnet, any static `ip route add
// 10.0.0.0/8 dev eth0`, and "0.0.0.0/0" for an on-link default. This host ARPs
// for every address in them, so the conflict check must not read the answers
// as a foreign network on the wire.
func OnLinkRoutes(iface string) []string {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil
	}
	return parseOnLink4(string(data), iface)
}

func parseOnLink4(data, iface string) []string {
	var out []string
	for i, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 8 || f[0] != iface || f[2] != "00000000" {
			continue
		}
		flags, _ := strconv.ParseUint(f[3], 16, 32)
		if flags&0x1 == 0 { // RTF_UP
			continue
		}
		dst, err1 := strconv.ParseUint(f[1], 16, 32)
		mask, err2 := strconv.ParseUint(f[7], 16, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		ip, m := make(net.IP, 4), make(net.IPMask, 4)
		binary.LittleEndian.PutUint32(ip, uint32(dst))
		binary.LittleEndian.PutUint32(m, uint32(mask))
		ones, bits := m.Size()
		if bits == 0 { // not a contiguous mask
			continue
		}
		out = append(out, fmt.Sprintf("%s/%d", ip.Mask(m), ones))
	}
	return out
}
