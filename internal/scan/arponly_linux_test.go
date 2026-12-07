//go:build linux

package scan

import (
	"encoding/binary"
	"net"
	"syscall"
	"testing"
	"time"
)

// neighMsg builds an RTM_NEWNEIGH payload the way the kernel lays it out.
func neighMsg(state uint16, ip net.IP, mac net.HardwareAddr, confirmedTicks uint32, withAge bool) []byte {
	b := make([]byte, 12)
	b[0] = syscall.AF_INET
	binary.NativeEndian.PutUint16(b[8:10], state)
	attr := func(typ uint16, val []byte) {
		hdr := make([]byte, 4)
		binary.NativeEndian.PutUint16(hdr[0:2], uint16(4+len(val)))
		binary.NativeEndian.PutUint16(hdr[2:4], typ)
		b = append(b, hdr...)
		b = append(b, val...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	if ip != nil {
		if v4 := ip.To4(); v4 != nil {
			attr(ndaDst, v4)
		} else {
			b[0] = syscall.AF_INET6
			attr(ndaDst, ip.To16())
		}
	}
	if mac != nil {
		attr(ndaLLAddr, mac) // 6 bytes: exercises the alignment padding
	}
	if withAge {
		ci := make([]byte, 16)
		binary.NativeEndian.PutUint32(ci[0:4], confirmedTicks)
		attr(ndaCacheInfo, ci)
	}
	return b
}

func TestParseNeigh(t *testing.T) {
	ip := net.ParseIP("192.0.2.26")
	mac, _ := net.ParseMAC("02:00:5e:10:00:01")
	const reachable, stale = 0x02, 0x04

	gotIP, gotMAC, age, ok := parseNeigh(neighMsg(reachable, ip, mac, 250, true))
	if !ok || gotIP != "192.0.2.26" || gotMAC != "02:00:5e:10:00:01" {
		t.Fatalf("got %q %q ok=%v", gotIP, gotMAC, ok)
	}
	if age != 2500*time.Millisecond {
		t.Errorf("age = %s, want 2.5s (250 ticks at USER_HZ 100)", age)
	}

	// A stale entry is still an answer; what matters is how old, and that is
	// the caller's judgement.
	if _, _, age, ok := parseNeigh(neighMsg(stale, ip, mac, 90000, true)); !ok || age != 15*time.Minute {
		t.Errorf("stale entry: ok=%v age=%s", ok, age)
	}

	// IPv6 (F54): the same layout with a 16-byte destination.
	v6 := net.ParseIP("2001:db8::53")
	if gotIP, gotMAC, _, ok := parseNeigh(neighMsg(reachable, v6, mac, 10, true)); !ok || gotIP != "2001:db8::53" || gotMAC != "02:00:5e:10:00:01" {
		t.Errorf("IPv6 entry: got %q %q ok=%v", gotIP, gotMAC, ok)
	}
	// A 4-byte destination under AF_INET6 is malformed, not an IPv4 entry.
	bad := neighMsg(reachable, ip, mac, 10, true)
	bad[0] = syscall.AF_INET6
	if _, _, _, ok := parseNeigh(bad); ok {
		t.Error("AF_INET6 with a 4-byte destination accepted")
	}

	rejected := map[string][]byte{
		"incomplete — asked, nobody answered": neighMsg(nudIncomplete, ip, nil, 0, true),
		"failed":                              neighMsg(nudFailed, ip, nil, 0, true),
		"permanent — configuration, not seen": neighMsg(nudPermanent, ip, mac, 0, true),
		"noarp":                               neighMsg(nudNoARP, ip, mac, 0, true),
		"no hardware address":                 neighMsg(reachable, ip, nil, 0, true),
		"no age, so no way to call it fresh":  neighMsg(reachable, ip, mac, 0, false),
		"all-zero MAC":                        neighMsg(reachable, ip, net.HardwareAddr{0, 0, 0, 0, 0, 0}, 0, true),
		"truncated":                           neighMsg(reachable, ip, mac, 0, true)[:10],
		"empty":                               nil,
	}
	for name, msg := range rejected {
		if _, _, _, ok := parseNeigh(msg); ok {
			t.Errorf("%s: accepted as a live neighbour", name)
		}
	}
}

func FuzzParseNeigh(f *testing.F) {
	f.Add(neighMsg(0x02, net.ParseIP("10.0.0.1"), net.HardwareAddr{1, 2, 3, 4, 5, 6}, 10, true))
	f.Add([]byte{syscall.AF_INET, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 3, 0, 1, 0})
	// Found by this fuzzer on its first run: a final attribute whose length is
	// not a multiple of four and is not padded, which walked off the buffer.
	f.Add([]byte{syscall.AF_INET, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 7, 0, 1, 0, 9, 9, 9})
	f.Fuzz(func(t *testing.T, b []byte) {
		parseNeigh(b) // must not panic or loop on anything the kernel could never send
	})
}

// An ARP-only host is alive, has no RTT and no ports, and is flagged as such —
// and a host narc found the ordinary way is never relabelled.
func TestFinalizeFlagsARPOnlyHosts(t *testing.T) {
	hosts := []Host{
		{IP: "192.0.2.1", Alive: true, ICMP: true},
		{IP: "192.0.2.2", Alive: true, OpenPorts: []int{22}},
		{IP: "192.0.2.3", Alive: true, Loss: 100}, // as AddARPOnly appends it
	}
	Finalize(hosts)
	has := func(h Host, f string) bool {
		for _, x := range h.Flags {
			if x == f {
				return true
			}
		}
		return false
	}
	if has(hosts[0], FlagARPOnly) || has(hosts[1], FlagARPOnly) {
		t.Error("a host that answered a probe was flagged arp-only")
	}
	if !has(hosts[2], FlagARPOnly) {
		t.Error("a host known only from ARP was not flagged")
	}
	if !has(hosts[1], "no-icmp") {
		t.Error("no-icmp flag lost")
	}
}
