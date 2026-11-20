// Package oui names the manufacturer behind a MAC address.
//
// The Hosts table and every conflict narc reports print MACs, because a MAC is
// how a device is traced to a switch port. But "a4:83:e7:…" says nothing to the
// person reading it, and "Apple" or "Raspberry Pi" usually says which device it
// is at a glance (SCAN-01, F26).
//
// The table is IEEE's MA-L registry (the first three bytes, 24-bit
// assignments), embedded and gzip-compressed, read once on first use. The
// smaller MA-M and MA-S blocks are not included: they are rare on a LAN.
package oui

//go:generate go run ./gen -out oui.tsv.gz

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"net"
	"sort"
	"strings"
	"sync"
)

//go:embed oui.tsv.gz
var blob []byte

var (
	once     sync.Once
	prefixes []uint32 // sorted
	names    []string // parallel to prefixes
)

func load() {
	zr, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		return
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		hex, name, ok := strings.Cut(sc.Text(), "\t")
		if !ok || len(hex) != 6 {
			continue
		}
		var p uint32
		for _, c := range hex {
			p <<= 4
			switch {
			case c >= '0' && c <= '9':
				p |= uint32(c - '0')
			case c >= 'A' && c <= 'F':
				p |= uint32(c-'A') + 10
			}
		}
		prefixes = append(prefixes, p)
		names = append(names, name)
	}
}

// Randomized is what Vendor returns for a locally administered address. Phones
// and laptops now use a different random MAC per network by default, so on a
// home or office LAN this is often the most common "vendor" of all — and saying
// so is more useful than a blank.
const Randomized = "randomized"

// Vendor returns the organisation the MAC's prefix is registered to,
// Randomized for a locally administered address, or "" when unknown.
func Vendor(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) < 3 {
		return ""
	}
	// All zeros is an incomplete neighbour entry, not a Xerox device (IEEE did
	// assign 00:00:00 to Xerox); all ones is broadcast.
	if allBytes(hw, 0x00) || allBytes(hw, 0xff) {
		return ""
	}
	if hw[0]&0x02 != 0 {
		// A few locally administered prefixes are conventions, not chance.
		switch {
		case hw[0] == 0x52 && hw[1] == 0x54 && hw[2] == 0x00:
			return "QEMU/KVM virtual NIC"
		case hw[0] == 0x02 && hw[1] == 0x42:
			return "Docker virtual NIC"
		}
		return Randomized
	}
	once.Do(load)
	p := uint32(hw[0])<<16 | uint32(hw[1])<<8 | uint32(hw[2])
	i := sort.Search(len(prefixes), func(i int) bool { return prefixes[i] >= p })
	if i < len(prefixes) && prefixes[i] == p {
		return names[i]
	}
	return ""
}

// Len is how many prefixes the embedded table holds.
func Len() int {
	once.Do(load)
	return len(prefixes)
}

func allBytes(b []byte, v byte) bool {
	for _, c := range b {
		if c != v {
			return false
		}
	}
	return true
}
