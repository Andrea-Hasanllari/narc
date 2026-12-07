//go:build linux

package scan

import (
	"encoding/binary"
	"net"
	"syscall"
	"time"
)

// Neighbour states from linux/neighbour.h that mean "no usable answer".
const (
	nudIncomplete = 0x01
	nudFailed     = 0x20
	nudNoARP      = 0x40
	nudPermanent  = 0x80
)

// Attribute types on an RTM_NEWNEIGH message.
const (
	ndaDst       = 1
	ndaLLAddr    = 2
	ndaCacheInfo = 3
)

// userHZ is the unit the kernel reports neighbour ages in (clock_t). It is 100
// on every Linux ABI narc builds for.
const userHZ = 100

// confirmedNeighbors returns the IPv4 addresses the kernel has had a link-layer
// answer from within the last maxAge, and the MAC each answered with.
//
// This is read over netlink rather than from /proc/net/arp because /proc says
// only that an entry is complete, not when it last heard from the device. A
// complete entry can be many minutes old, and "it answered ARP at some point
// this hour" is not evidence that it is on the network now. The kernel keeps
// the age; netlink is the only interface that hands it over.
func confirmedNeighbors(maxAge time.Duration) map[string]string {
	raw, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_INET)
	if err != nil {
		return nil
	}
	msgs, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWNEIGH {
			continue
		}
		ip, mac, age, ok := parseNeigh(m.Data)
		if ok && age <= maxAge {
			out[ip] = mac
		}
	}
	return out
}

// NeighborMACs is every address, of either family, the kernel has a
// link-layer answer for — whatever its age — and the MAC it answered with.
// Two addresses with one MAC are one machine's: how the console tells that
// an IPv6 resolver is the IPv4 gateway (F54).
func NeighborMACs() map[string]string {
	raw, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_UNSPEC)
	if err != nil {
		return nil
	}
	msgs, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWNEIGH {
			continue
		}
		if ip, mac, _, ok := parseNeigh(m.Data); ok {
			out[ip] = mac
		}
	}
	return out
}

// parseNeigh decodes one RTM_NEWNEIGH payload: a 12-byte ndmsg, then
// attributes. ok is false for anything that is not a live IPv4 or IPv6 entry
// with a hardware address and an age. confirmedNeighbors asks for IPv4 alone.
func parseNeigh(b []byte) (ip, mac string, age time.Duration, ok bool) {
	const ndmsgLen = 12
	if len(b) < ndmsgLen || (b[0] != syscall.AF_INET && b[0] != syscall.AF_INET6) {
		return "", "", 0, false
	}
	dstLen := 4
	if b[0] == syscall.AF_INET6 {
		dstLen = 16
	}
	state := binary.NativeEndian.Uint16(b[8:10])
	if state&(nudIncomplete|nudFailed|nudNoARP|nudPermanent) != 0 {
		// Permanent and NOARP entries are configuration, not observation: they
		// are "present" whether or not anything is plugged in.
		return "", "", 0, false
	}

	var haveAge bool
	for attrs := b[ndmsgLen:]; len(attrs) >= 4; {
		alen := int(binary.NativeEndian.Uint16(attrs[0:2]))
		atype := binary.NativeEndian.Uint16(attrs[2:4])
		if alen < 4 || alen > len(attrs) {
			break
		}
		val := attrs[4:alen]
		switch atype {
		case ndaDst:
			if len(val) == dstLen {
				ip = net.IP(val).String()
			}
		case ndaLLAddr:
			if len(val) == 6 {
				mac = net.HardwareAddr(val).String()
			}
		case ndaCacheInfo:
			// struct nda_cacheinfo { u32 confirmed, used, updated, refcnt },
			// each an age in clock ticks. confirmed is the one that means "the
			// device itself answered".
			if len(val) >= 4 {
				ticks := binary.NativeEndian.Uint32(val[0:4])
				age = time.Duration(ticks) * time.Second / userHZ
				haveAge = true
			}
		}
		// Attributes are 4-byte aligned, but the last one need not be padded
		// out — and bytes that did not come from a kernel need not be anything.
		next := (alen + 3) &^ 3
		if next > len(attrs) {
			break
		}
		attrs = attrs[next:]
	}
	if ip == "" || mac == "" || mac == "00:00:00:00:00:00" || !haveAge {
		return "", "", 0, false
	}
	return ip, mac, age, true
}
