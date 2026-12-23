package scan

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// These three parsers read bytes that narc does not control: a NetBIOS node
// status reply and an mDNS answer both come from whatever host answered on the
// subnet being scanned. Truncated, hostile and simply weird input therefore has
// to return "" rather than panic or hang. Everything below is either a real
// wire capture's shape or a deliberate abuse of it.

// ---- name encoding (our side of the wire) ---------------------------------

func TestEncodeNetBIOSName(t *testing.T) {
	// The wildcard "*" is the query narc actually sends. Its first-level
	// encoding is the well-known "CKAAAA...AA" — 32 bytes.
	got := encodeNetBIOSName("*")
	if len(got) != 32 {
		t.Fatalf("len = %d, want 32", len(got))
	}
	if want := "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; string(got) != want {
		t.Errorf("encode(*) = %q, want %q", got, want)
	}
}

func TestEncodeNetBIOSNameOverlongIsTruncated(t *testing.T) {
	// copy() into a 16-byte array bounds this; assert it rather than trust it.
	got := encodeNetBIOSName(strings.Repeat("Z", 40))
	if len(got) != 32 {
		t.Fatalf("len = %d, want 32", len(got))
	}
}

func TestReverseInAddr(t *testing.T) {
	tests := []struct{ ip, want string }{
		{"192.168.1.10", "10.1.168.192.in-addr.arpa"},
		{"10.0.0.1", "1.0.0.10.in-addr.arpa"},
		{"::1", ""},       // IPv6 has no in-addr.arpa form
		{"not-an-ip", ""}, // ParseIP fails
		{"", ""},          //
		{"1.2.3.4.5", ""}, // not parseable
	}
	for _, tt := range tests {
		if got := reverseInAddr(tt.ip); got != tt.want {
			t.Errorf("reverseInAddr(%q) = %q, want %q", tt.ip, got, tt.want)
		}
	}
}

func TestBuildReversePTRQuery(t *testing.T) {
	q := buildReversePTRQuery("192.168.1.10")
	if q == nil {
		t.Fatal("nil query for a valid IPv4")
	}
	// qdcount == 1, and the QU bit is set on the question class — without it a
	// responder multicasts its answer and our unicast socket never sees it.
	if q[4] != 0x00 || q[5] != 0x01 {
		t.Errorf("qdcount = %x %x, want 00 01", q[4], q[5])
	}
	if !bytes.HasSuffix(q, []byte{0x00, 0x0C, 0x80, 0x01}) {
		t.Errorf("tail = % x, want type PTR + class IN with QU bit", q[len(q)-4:])
	}
	if !bytes.Contains(q, []byte("in-addr")) {
		t.Error("query does not contain the in-addr.arpa name")
	}
	if buildReversePTRQuery("::1") != nil {
		t.Error("expected nil for a non-IPv4 address")
	}
}

// ---- NetBIOS node status --------------------------------------------------

// nbstat builds a node-status reply carrying the given (name, suffix, flags)
// entries, laid out the way a real Windows host answers.
func nbstat(entries ...nbEntry) []byte {
	b := make([]byte, 56)
	b[56-1] = 0 // rdlength low byte; unread by the parser, kept honest anyway
	b = append(b, byte(len(entries)))
	for _, e := range entries {
		name := make([]byte, 15)
		copy(name, e.name)
		for i := len(e.name); i < 15; i++ {
			name[i] = ' ' // real replies space-pad
		}
		b = append(b, name...)
		b = append(b, e.suffix, byte(e.flags>>8), byte(e.flags))
	}
	return b
}

type nbEntry struct {
	name   string
	suffix byte
	flags  uint16
}

func TestParseNBStat(t *testing.T) {
	const groupBit = 0x8000

	tests := []struct {
		name string
		in   []byte
		want string
	}{
		{"empty", nil, ""},
		{"header only", make([]byte, 56), ""},
		{"count but no entries", append(make([]byte, 56), 3), ""},
		{
			"unique workstation name",
			nbstat(nbEntry{"WORKSTATION", 0x00, 0x0400}),
			"WORKSTATION",
		},
		{
			// The group entry (the workgroup) shares suffix 0x00 and must not
			// be mistaken for the machine name.
			"group entry with the same suffix is skipped",
			nbstat(
				nbEntry{"WORKGROUP", 0x00, groupBit},
				nbEntry{"DESKTOP-A1", 0x00, 0x0400},
			),
			"DESKTOP-A1",
		},
		{
			// Suffix 0x20 is the file-server service, not the computer name.
			"non-zero suffix is skipped",
			nbstat(
				nbEntry{"SRV01", 0x20, 0x0400},
				nbEntry{"SRV01", 0x00, 0x0400},
			),
			"SRV01",
		},
		{
			"only a group name yields nothing",
			nbstat(nbEntry{"WORKGROUP", 0x00, groupBit}),
			"",
		},
		{
			"blank name is not returned",
			nbstat(nbEntry{"", 0x00, 0x0400}),
			"",
		},
		{
			// A truncated final entry must be dropped, not read past.
			"count claims more entries than the packet holds",
			append(nbstat(nbEntry{"HOST1", 0x00, 0x0400})[:56+1+18], 0xFF, 0xFF),
			"HOST1",
		},
		{
			"NUL padding is trimmed like space padding",
			func() []byte {
				b := nbstat(nbEntry{"PADDED", 0x00, 0x0400})
				for i := 56 + 1 + len("PADDED"); i < 56+1+15; i++ {
					b[i] = 0x00
				}
				return b
			}(),
			"PADDED",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseNBStat(tt.in); got != tt.want {
				t.Errorf("parseNBStat = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseNBStatCountIsNotTrusted(t *testing.T) {
	// A reply claiming 255 entries in a 60-byte packet must stop at the packet
	// end, not read off it.
	b := make([]byte, 56)
	b = append(b, 0xFF)
	b = append(b, make([]byte, 4)...)
	if got := parseNBStat(b); got != "" {
		t.Errorf("parseNBStat = %q, want empty", got)
	}
}

// ---- mDNS / DNS PTR -------------------------------------------------------

// ptrReply builds a minimal DNS response: one question, one PTR answer whose
// rdata is the encoded name, with the answer's owner name given as a
// compression pointer to the question — exactly what a responder emits.
func ptrReply(target string) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x00, 0x00, 0x84, 0x00}) // id, flags (response, AA)
	b.Write([]byte{0x00, 0x01})             // qdcount
	b.Write([]byte{0x00, 0x01})             // ancount
	b.Write([]byte{0x00, 0x00, 0x00, 0x00}) // nscount, arcount
	writeName(&b, "10.1.168.192.in-addr.arpa")
	b.Write([]byte{0x00, 0x0C, 0x00, 0x01}) // qtype PTR, qclass IN

	b.Write([]byte{0xC0, 0x0C})             // answer name -> offset 12
	b.Write([]byte{0x00, 0x0C, 0x00, 0x01}) // type PTR, class IN
	b.Write([]byte{0x00, 0x00, 0x00, 0x78}) // ttl
	var rd bytes.Buffer
	writeName(&rd, target)
	b.Write([]byte{byte(rd.Len() >> 8), byte(rd.Len())})
	b.Write(rd.Bytes())
	return b.Bytes()
}

func writeName(b *bytes.Buffer, name string) {
	for _, l := range strings.Split(name, ".") {
		b.WriteByte(byte(len(l)))
		b.WriteString(l)
	}
	b.WriteByte(0x00)
}

func TestParsePTRAnswer(t *testing.T) {
	if got, want := parsePTRAnswer(ptrReply("macbook.local")), "macbook.local"; got != want {
		t.Errorf("parsePTRAnswer = %q, want %q", got, want)
	}
}

func TestParsePTRAnswerSkipsNonPTRAnswers(t *testing.T) {
	// Two answers, the first a TXT, and the PTR must still be found. Built by
	// hand because the shape (not just the bytes) is what is under test.
	var b bytes.Buffer
	b.Write([]byte{0x00, 0x00, 0x84, 0x00})
	b.Write([]byte{0x00, 0x00}) // qdcount 0 — parser skips a name at 12 anyway
	b.Write([]byte{0x00, 0x02}) // ancount 2
	b.Write([]byte{0x00, 0x00, 0x00, 0x00})
	writeName(&b, "x")                      // the "question" name the parser skips
	b.Write([]byte{0x00, 0x00, 0x00, 0x00}) // qtype+qclass

	b.WriteByte(0x00)                       // answer 1 owner: root
	b.Write([]byte{0x00, 0x10, 0x00, 0x01}) // type TXT
	b.Write([]byte{0x00, 0x00, 0x00, 0x01}) // ttl
	b.Write([]byte{0x00, 0x03})             // rdlength
	b.Write([]byte("abc"))

	b.WriteByte(0x00)                       // answer 2 owner: root
	b.Write([]byte{0x00, 0x0C, 0x00, 0x01}) // type PTR
	b.Write([]byte{0x00, 0x00, 0x00, 0x01}) // ttl
	var rd bytes.Buffer
	writeName(&rd, "printer.local")
	b.Write([]byte{byte(rd.Len() >> 8), byte(rd.Len())})
	b.Write(rd.Bytes())

	if got, want := parsePTRAnswer(b.Bytes()), "printer.local"; got != want {
		t.Errorf("parsePTRAnswer = %q, want %q", got, want)
	}
}

func TestParsePTRAnswerMalformed(t *testing.T) {
	full := ptrReply("host.local")

	tests := []struct {
		name string
		in   []byte
	}{
		{"nil", nil},
		{"short of a header", make([]byte, 11)},
		{"header only, ancount 0", make([]byte, 12)},
		{"ancount claimed, body absent", []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}},
		{"rdlength runs past the packet", func() []byte {
			b := append([]byte(nil), full...)
			b[len(b)-3] = 0xFF // inflate the PTR rdlength
			return b
		}()},
		{"ancount is 65535", func() []byte {
			b := append([]byte(nil), full...)
			b[6], b[7] = 0xFF, 0xFF
			return b
		}()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_ = parsePTRAnswer(tt.in) // must not panic; value is unconstrained
		})
	}

	// Every truncation of a valid reply must also survive.
	for i := 0; i < len(full); i++ {
		_ = parsePTRAnswer(full[:i])
	}
}

// TestReadNameTerminates is the regression test for a parser that did not.
// A compression pointer aimed at its own offset made readName loop forever,
// hanging the resolveName goroutine that called it — reachable by any host that
// answered narc's mDNS query with 20 bytes of its choosing.
func TestReadNameTerminates(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
	}{
		{"pointer to itself", func() []byte {
			b := make([]byte, 20)
			b[6], b[7] = 0, 1
			b[12], b[13] = 0xC0, 0x0C
			return b
		}()},
		{"two pointers aimed at each other", func() []byte {
			// Each points backwards from where it sits, yet together they cycle:
			// 20 -> 12, then the label at 12 ends in a pointer back to 20.
			b := make([]byte, 40)
			b[6], b[7] = 0, 1
			b[12], b[13] = 0xC0, 0x14 // -> 20
			b[20], b[21] = 0xC0, 0x0C // -> 12
			return b
		}()},
		{"pointer chain to the end of the buffer", func() []byte {
			b := make([]byte, 600)
			b[6], b[7] = 0, 1
			for i := 12; i+1 < len(b); i += 2 {
				b[i], b[i+1] = 0xC0, byte(i+2)
			}
			return b
		}()},
		{"label that claims to run past the end", []byte{0x3F, 'a', 'b'}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = readName(tt.in, 12)
				_ = parsePTRAnswer(tt.in)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("readName did not terminate")
			}
		})
	}
}

// TestReadNameFollowsLegitimateCompression pins the behaviour the termination
// rule must not break: a backward pointer chain, which is what real responders
// emit, still has to resolve.
func TestReadNameFollowsLegitimateCompression(t *testing.T) {
	var b bytes.Buffer
	b.Write(make([]byte, 12)) // header
	writeName(&b, "local")    // "local" at offset 12
	start := b.Len()
	b.WriteByte(7)
	b.WriteString("printer")
	b.Write([]byte{0xC0, 0x0C}) // ... then jump back to "local"

	name, next := readName(b.Bytes(), start)
	if want := "printer.local"; name != want {
		t.Errorf("name = %q, want %q", name, want)
	}
	if want := start + 1 + 7 + 2; next != want {
		t.Errorf("next = %d, want %d (just past the pointer)", next, want)
	}
}

func TestReadNameCapsLength(t *testing.T) {
	// 300 single-byte labels: more than the 255-byte DNS maximum, so the
	// assembled name must be cut short rather than grown to fit.
	var b bytes.Buffer
	b.Write(make([]byte, 12))
	for i := 0; i < 300; i++ {
		b.WriteByte(1)
		b.WriteByte('a')
	}
	b.WriteByte(0)
	name, _ := readName(b.Bytes(), 12)
	if len(name) > 255 {
		t.Errorf("name length = %d, want <= 255", len(name))
	}
}

// ---- fuzz -----------------------------------------------------------------
//
// The hang above was found by hand. These exist so the next one isn't.

func FuzzParsePTRAnswer(f *testing.F) {
	f.Add(ptrReply("host.local"))
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 1, 0xC0, 0x0C, 0xC0, 0x0C, 0xC0, 0x0C})
	f.Add(make([]byte, 12))
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		got := parsePTRAnswer(b)
		if len(got) > 255 {
			t.Errorf("name of %d bytes from a %d-byte packet", len(got), len(b))
		}
	})
}

func FuzzParseNBStat(f *testing.F) {
	f.Add(nbstat(nbEntry{"HOST", 0x00, 0x0400}))
	f.Add(make([]byte, 56))
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		if got := parseNBStat(b); len(got) > 15 {
			t.Errorf("name of %d bytes, want <= 15", len(got))
		}
	})
}

func TestNamesFromTheNetworkCannotDriveATerminal(t *testing.T) {
	const evil = "\x1b[2Jprinter\u202e.local"
	for _, c := range [][3]string{{evil, "", ""}, {"", evil, ""}, {"", "", evil}, {"\x1b", evil, ""}} {
		if name, _ := pickName(c[0], c[1], c[2], true); name != "[2Jprinter.local" {
			t.Errorf("%q gave %q", c, name)
		}
	}
}
