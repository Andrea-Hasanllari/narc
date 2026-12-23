package scan

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/plain"
)

// resolveName finds the best available name for a host and reports its source.
// Priority: NetBIOS (real Windows names) → mDNS (.local) → forward-confirmed PTR
// → unconfirmed PTR (flagged "ptr?" — e.g. a consumer router's fake Host-NNN).
//
// All three sources are queried concurrently and only *then* ranked. Queried in
// series, each source paid its own full timeout before the next began, so naming
// a host that answers none of them cost up to 4×Timeout (PTR needs two
// sequential lookups to forward-confirm). Concurrently it costs the slowest
// single source instead of their sum. The trade is that a host which would have
// answered NetBIOS immediately now also gets an mDNS and a PTR query — three
// small packets rather than one, for a bounded latency win.
func resolveName(ctx context.Context, ip string, o Options) (name, source string) {
	to := o.Timeout

	var (
		wg       sync.WaitGroup
		nb, md   string
		ptr      string
		ptrValid bool
	)
	wg.Add(3)
	go func() { defer wg.Done(); nb = netbiosName(ip, to) }()
	go func() { defer wg.Done(); md = mdnsName(ip, to) }()
	go func() { defer wg.Done(); ptr, ptrValid = ptrName(ctx, ip, o.resolver(), to) }()
	wg.Wait()
	return pickName(nb, md, ptr, ptrValid)
}

// pickName chooses between what the sources said. Any device on the LAN can
// answer with whatever it likes, so all of it is cleaned first.
func pickName(nb, md, ptr string, ptrValid bool) (name, source string) {
	nb, md, ptr = plain.Text(nb), plain.Text(md), plain.Text(ptr)
	switch {
	case nb != "":
		return nb, "nb"
	case md != "":
		return md, "mdns"
	case ptr != "" && ptrValid:
		return ptr, "dns"
	case ptr != "":
		return ptr, "ptr?"
	}
	return "", ""
}

// ---- PTR with forward confirmation ---------------------------------------

func ptrName(ctx context.Context, ip string, res *net.Resolver, timeout time.Duration) (string, bool) {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	names, err := res.LookupAddr(c, ip)
	if err != nil || len(names) == 0 {
		return "", false
	}
	name := strings.TrimSuffix(names[0], ".")

	// Forward-confirm: a real PTR should resolve back to this IP. The router's
	// synthetic Host-NNN names don't, so they come back unconfirmed.
	c2, cancel2 := context.WithTimeout(ctx, timeout)
	defer cancel2()
	if addrs, err := res.LookupHost(c2, name); err == nil {
		for _, a := range addrs {
			if a == ip {
				return name, true
			}
		}
	}
	return name, false
}

// ---- NetBIOS node status (nbtstat -A) ------------------------------------

// netbiosName sends a unicast NetBIOS Node Status request (UDP/137) and returns
// the unique workstation name (suffix 0x00), or "" if the host doesn't answer.
func netbiosName(ip string, timeout time.Duration) string {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(ip, "137"), timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	var q bytes.Buffer
	q.Write([]byte{0x00, 0x00}) // transaction id
	q.Write([]byte{0x00, 0x00}) // flags
	q.Write([]byte{0x00, 0x01}) // questions
	q.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	q.WriteByte(0x20)                       // encoded name length
	q.Write(encodeNetBIOSName("*"))         // wildcard name → "CKAAA..."
	q.WriteByte(0x00)                       // name terminator
	q.Write([]byte{0x00, 0x21, 0x00, 0x01}) // type NBSTAT, class IN

	if _, err := conn.Write(q.Bytes()); err != nil {
		return ""
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return ""
	}
	return parseNBStat(buf[:n])
}

// encodeNetBIOSName applies first-level NetBIOS encoding: pad to 16 bytes, then
// split each byte into two nibbles and map to 'A'+nibble (16 bytes → 32).
func encodeNetBIOSName(name string) []byte {
	padded := make([]byte, 16)
	copy(padded, name)
	out := make([]byte, 32)
	for i, b := range padded {
		out[i*2] = 'A' + (b >> 4)
		out[i*2+1] = 'A' + (b & 0x0F)
	}
	return out
}

func parseNBStat(b []byte) string {
	// header(12) + RR name(34) + type(2) + class(2) + ttl(4) + rdlength(2) = 56
	const off = 56
	if len(b) <= off {
		return ""
	}
	count := int(b[off])
	idx := off + 1
	for i := 0; i < count; i++ {
		if idx+18 > len(b) {
			break
		}
		nameBytes := b[idx : idx+15]
		suffix := b[idx+15]
		flags := uint16(b[idx+16])<<8 | uint16(b[idx+17])
		group := flags&0x8000 != 0
		name := strings.TrimRight(string(nameBytes), " \x00")
		// suffix 0x00 + unique = the workstation/computer name
		if suffix == 0x00 && !group && name != "" {
			return name
		}
		idx += 18
	}
	return ""
}

// ---- mDNS reverse lookup --------------------------------------------------

// mdnsName sends a unicast mDNS reverse (PTR) query (UDP/5353, QU bit set) and
// returns the host's .local name, or "" if it doesn't respond.
func mdnsName(ip string, timeout time.Duration) string {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(ip, "5353"), timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(buildReversePTRQuery(ip)); err != nil {
		return ""
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return ""
	}
	return parsePTRAnswer(buf[:n])
}

// buildReversePTRQuery makes a DNS PTR query for an IPv4's in-addr.arpa name,
// with the mDNS QU (unicast-response) bit set on the question class.
func buildReversePTRQuery(ip string) []byte {
	rev := reverseInAddr(ip)
	if rev == "" {
		return nil
	}
	var b bytes.Buffer
	b.Write([]byte{0x00, 0x00})                         // id (mDNS uses 0)
	b.Write([]byte{0x00, 0x00})                         // flags
	b.Write([]byte{0x00, 0x01})                         // qdcount
	b.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}) // an/ns/ar counts
	for _, label := range strings.Split(rev, ".") {
		b.WriteByte(byte(len(label)))
		b.WriteString(label)
	}
	b.WriteByte(0x00)           // name terminator
	b.Write([]byte{0x00, 0x0C}) // type PTR
	b.Write([]byte{0x80, 0x01}) // class IN with QU bit
	return b.Bytes()
}

func reverseInAddr(ip string) string {
	p := net.ParseIP(ip).To4()
	if p == nil {
		return ""
	}
	return strconv.Itoa(int(p[3])) + "." + strconv.Itoa(int(p[2])) + "." +
		strconv.Itoa(int(p[1])) + "." + strconv.Itoa(int(p[0])) + ".in-addr.arpa"
}

// parsePTRAnswer returns the target name of the first PTR answer in a DNS
// response, following name-compression pointers.
func parsePTRAnswer(b []byte) string {
	if len(b) < 12 {
		return ""
	}
	ancount := int(b[6])<<8 | int(b[7])
	if ancount == 0 {
		return ""
	}
	off := 12
	off = skipName(b, off)
	off += 4 // qtype + qclass
	for i := 0; i < ancount; i++ {
		if off >= len(b) {
			return ""
		}
		off = skipName(b, off)
		if off+10 > len(b) {
			return ""
		}
		typ := int(b[off])<<8 | int(b[off+1])
		off += 8 // type(2) + class(2) + ttl(4)
		rdlen := int(b[off])<<8 | int(b[off+1])
		off += 2
		if typ == 12 { // PTR
			name, _ := readName(b, off)
			return strings.TrimSuffix(name, ".")
		}
		off += rdlen
	}
	return ""
}

// readName decodes the DNS name at off, following compression pointers, and
// returns it along with the offset just past the name in the original record.
//
// The two limits below are load-bearing, not defensive decoration. These bytes
// are whatever the host at the other end of the mDNS query chose to send, and
// the obvious reading of RFC 1035 — follow the pointer — does not terminate: a
// pointer to its own offset, or any cycle of them, spins here forever. That
// hangs the resolveName goroutine holding it, and the socket deadline has
// already expired by the time parsing starts, so nothing rescues it; one
// malformed reply wedges the whole sweep at 100% of a core.
//
// So a pointer must target a strictly lower offset than the previous pointer
// did. That makes the sequence of jump targets strictly decreasing and bounded
// below, hence finite, and it is what a conforming encoder emits anyway — RFC
// 1035 §4.1.4 defines a pointer as referring to a *prior* occurrence. Comparing
// against the previous pointer rather than the current offset matters: two
// pointers that each point backwards can still point at each other.
func readName(b []byte, off int) (string, int) {
	const maxName = 255 // RFC 1035 §2.3.4, and the cap on how much a reply can make us assemble
	var labels []string
	total := 0
	lastPtr := len(b) // no jump taken yet, so any target is "lower than the last"
	jumped := false
	next := off
	for off < len(b) {
		l := int(b[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 == 0xC0 { // compression pointer
			if off+1 >= len(b) {
				break
			}
			target := (l&0x3F)<<8 | int(b[off+1])
			if target >= lastPtr {
				break // cycle, or a forward pointer we won't chase
			}
			if !jumped {
				next = off + 2
			}
			lastPtr, off, jumped = target, target, true
			continue
		}
		off++
		if off+l > len(b) {
			break
		}
		total += l + 1
		if total > maxName {
			break
		}
		labels = append(labels, string(b[off:off+l]))
		off += l
	}
	if !jumped {
		next = off
	}
	return strings.Join(labels, "."), next
}

func skipName(b []byte, off int) int {
	_, next := readName(b, off)
	return next
}
