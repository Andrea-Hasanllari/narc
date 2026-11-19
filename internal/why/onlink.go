package why

import (
	"fmt"
	"net"

	"github.com/Andrea-Hasanllari/narc/internal/doctor"
)

// segment is one of this host's directly connected subnets.
type segment struct {
	Iface string
	Net   *net.IPNet
}

// localSegments lists the subnets this host is directly attached to.
func localSegments() []segment {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []segment
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
				out = append(out, segment{Iface: ifc.Name, Net: n})
			}
		}
	}
	return out
}

// onLink returns the segment ip sits on, if it is one of ours. A host address
// (/32, /128) is not a segment: nothing else lives on it.
func onLink(ip string, segs []segment) (segment, bool) {
	p := net.ParseIP(ip)
	if p == nil {
		return segment{}, false
	}
	for _, s := range segs {
		ones, bits := s.Net.Mask.Size()
		if ones == bits {
			continue
		}
		if s.Net.Contains(p) && !s.Net.IP.Equal(p) {
			return s, true
		}
	}
	return segment{}, false
}

// onLinkLayer rewrites a broken L3 for a target on this host's own segment.
//
// There is no router between here and an on-link address, so walking the path
// to find "the hop that rejects it" finds this host: the kernel asks the
// segment who has the address, nobody answers, and it reports host-unreachable
// from its own address. narc used to print that as "192.168.1.10 is actively
// rejecting it… that router is where to look" — about the machine it was
// running on.
//
// The neighbour table says which of two very different things happened. If
// the address answered ARP, a device is there and is dropping everything narc
// sent it. If it did not, nothing on the wire claims the address at all.
func onLinkLayer(l *Layer, target, ip string, seg segment, mac string, answered bool) {
	subnet := seg.Net.IP.Mask(seg.Net.Mask).String() + "/" + maskBits(seg.Net)
	if answered {
		f := doctor.NewFinding(doctor.Critical, "route",
			fmt.Sprintf("%s is on the segment (answered ARP as %s) but ignores ping and the port", ip, mac),
			"the device is up and dropping traffic: check its own firewall, or whether this port is the right one")
		f.Detail = fmt.Sprintf("on %s's subnet %s — no router involved", seg.Iface, subnet)
		l.Finding = &f
		l.Verdict = fmt.Sprintf("%s is there — it answered ARP as %s on %s — but drops ping and every probe narc sent. "+
			"that is a firewall on the device itself, not the network.", target, mac, seg.Iface)
		return
	}
	f := doctor.NewFinding(doctor.Critical, "route",
		fmt.Sprintf("nothing on %s answers ARP for %s", seg.Iface, ip),
		fmt.Sprintf("the device is off, unplugged, on another VLAN, or not using this address: ip neigh show %s", ip))
	f.Detail = fmt.Sprintf("%s is on %s's own subnet %s — no router involved", ip, seg.Iface, subnet)
	l.Finding = &f
	l.Verdict = fmt.Sprintf("%s isn't reachable: nothing on %s's segment (%s) answers for %s. "+
		"the device is off, unplugged, on another VLAN, or doesn't have that address — no router is involved.",
		target, seg.Iface, subnet, ip)
}

func maskBits(n *net.IPNet) string {
	ones, _ := n.Mask.Size()
	return fmt.Sprint(ones)
}

// isOwnAddress reports whether ip is assigned to one of this host's interfaces.
func isOwnAddress(ip string) bool {
	p := net.ParseIP(ip)
	addrs, err := net.InterfaceAddrs()
	if p == nil || err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(p) {
			return true
		}
	}
	return false
}
