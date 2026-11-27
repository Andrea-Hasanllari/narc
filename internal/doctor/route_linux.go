//go:build linux

package doctor

import (
	"encoding/binary"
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
