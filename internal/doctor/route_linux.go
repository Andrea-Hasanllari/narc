//go:build linux

package doctor

import (
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"strings"
)

// defaultRoute returns the interface name and gateway IP of the lowest-metric
// default route, read from /proc/net/route.
//
// Columns are: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
// A Destination of all-zeroes is the default route, and the addresses are
// little-endian hex the same way /proc/net/tcp writes them.
func defaultRoute() (iface, gateway string, ok bool) {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return "", "", false
	}
	bestMetric := -1
	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 { // header
			continue
		}
		f := strings.Fields(line)
		if len(f) < 7 || f[1] != "00000000" {
			continue
		}
		metric, err := strconv.Atoi(f[6])
		if err != nil {
			continue
		}
		if bestMetric >= 0 && metric >= bestMetric {
			continue
		}
		gw, ok := decodeLEHexIP(f[2])
		if !ok {
			continue
		}
		iface, gateway, bestMetric = f[0], gw, metric
	}
	return iface, gateway, bestMetric >= 0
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
