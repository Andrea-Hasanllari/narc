//go:build linux

package remote

import (
	"io/fs"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/Andrea-Hasanllari/narc/internal/baseline"
	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/nic"
)

// BuildPosture turns a collection into the inputs baseline.Capture wants. It
// deliberately reuses the local parsers — conns.ParseProcNetRows and nic's
// fs.FS reader — rather than growing a second implementation that would drift.
func (c *Collection) BuildPosture() (*Posture, error) {
	p := &Posture{Hostname: c.Hostname}

	// Interfaces: the local collector, pointed at the collected files.
	sub, err := fs.Sub(c.FS(), "sys/class/net")
	if err == nil {
		if s, err := nic.Collect(nic.Options{FS: sub}); err == nil {
			p.Links = s.Links
		} else {
			p.Limits = append(p.Limits, "interface counters could not be read: "+err.Error())
		}
	}
	if len(p.Links) == 0 {
		p.Unread = append(p.Unread, baseline.PartLinks)
		p.Limits = append(p.Limits,
			"no interfaces were readable under /sys/class/net — physical-layer facts are missing from this posture")
	}

	// Listeners, straight through the /proc parser the local path uses.
	tables := []struct {
		path, proto string
		udp         bool
	}{
		{"/proc/net/tcp", "tcp", false},
		{"/proc/net/tcp6", "tcp6", false},
		{"/proc/net/udp", "udp", true},
		{"/proc/net/udp6", "udp6", true},
	}
	var gotAny bool
	for _, t := range tables {
		b, ok := c.File(t.path)
		if !ok {
			// Not there at all means a kernel without IPv6, say. There and not
			// readable means listeners that narc does not know about.
			if slices.Contains(c.Unreadable, t.path) {
				p.Unread = append(p.Unread, t.proto)
				p.Limits = append(p.Limits, t.path+" could not be read, so "+t.proto+" listeners are missing")
			}
			continue
		}
		gotAny = true
		socks, err := conns.ParseProcNetRows(strings.NewReader(string(b)), t.proto, t.udp)
		if err != nil {
			p.Unread = append(p.Unread, t.proto)
			p.Limits = append(p.Limits, t.path+" could not be parsed, so "+t.proto+" listeners are missing: "+err.Error())
			continue
		}
		p.Listeners = append(p.Listeners, socks...)
	}
	if !gotAny {
		p.Unread = append(p.Unread, "tcp", "tcp6", "udp", "udp6")
		p.Limits = append(p.Limits, "no socket tables were readable under /proc/net — the listener list is empty, not empty-because-nothing-listens")
	} else {
		p.Limits = append(p.Limits,
			"listeners have no owning process or systemd unit: pid attribution needs /proc/<pid>/fd and unit attribution needs netlink, neither of which survives an SSH file read")
	}

	for path, part := range map[string]string{"/proc/net/route": baseline.PartRoute, "/etc/resolv.conf": baseline.PartResolvers} {
		if _, ok := c.File(path); !ok {
			p.Unread = append(p.Unread, part)
			p.Limits = append(p.Limits, path+" could not be read")
		}
	}
	slices.Sort(p.Unread)
	slices.Sort(p.Limits)
	p.Limits = append(p.Limits, "the subnet: no file that narc reads over SSH holds it")
	p.Location = c.location()
	return p, nil
}

// location reconstructs where the remote host sits, from the same two files the
// local implementation reads.
func (c *Collection) location() doctor.Location {
	var l doctor.Location
	if b, ok := c.File("/proc/net/route"); ok {
		l.Iface, l.Gateway = parseRoute(string(b))
	}
	if b, ok := c.File("/etc/resolv.conf"); ok {
		l.Resolvers = parseResolvConf(string(b))
	}
	// The remote subnet would need the interface's addresses, which are not in
	// any file /proc exposes per-interface in a parseable way; `ip addr` output
	// would mean shelling out to a tool that may not exist. Left empty rather
	// than guessed — every consumer treats an empty subnet as "not checked".
	return l
}

// parseRoute reads /proc/net/route for the default route. The file is
// tab-separated with a header, and addresses are little-endian hex — the same
// encoding /proc/net/tcp uses.
func parseRoute(s string) (iface, gateway string) {
	for i, ln := range strings.Split(s, "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 3 {
			continue
		}
		if f[1] != "00000000" { // destination 0.0.0.0 = the default route
			continue
		}
		v, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil {
			continue
		}
		if v == 0 {
			return f[0], "" // point-to-point default (wg0, tun0): no next hop, not "0.0.0.0"
		}
		ip := make(net.IP, 4)
		ip[0], ip[1], ip[2], ip[3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
		return f[0], ip.String()
	}
	return "", ""
}

func parseResolvConf(s string) []string {
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) >= 2 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}
