package hostdetail

import (
	"strings"
	"testing"
)

// A banner is the one string in narc that a scanned host writes and narc's own
// operator reads. It reaches the terminal through `narc why`'s verdict line and
// the host-detail panel, so what it may contain is a correctness question, not
// a cosmetic one.

func TestFirstLine(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"ssh banner", "SSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-OpenSSH_9.6"},
		{"http status line", "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n", "HTTP/1.1 200 OK"},
		{"smtp greeting", "220 mail.example.com ESMTP Postfix\r\n", "220 mail.example.com ESMTP Postfix"},
		{"no terminator", "redis_version:7.2.4", "redis_version:7.2.4"},
		{"surrounding whitespace", "  MySQL  \r\n", "MySQL"},
		{"nul padding from a fixed-size read", "banner\x00\x00\x00\x00", "banner"},
		{"empty", "", ""},
		{"only a newline", "\r\n", ""},

		// The reason firstLine sanitises at all. Each of these is a line a
		// listener can send that would otherwise reach the terminal as control
		// input rather than as text.
		{"ansi colour", "\x1b[1;32mHEALTHY\x1b[0m", "?[1;32mHEALTHY?[0m"},
		{"cursor movement", "nginx\x1b[2K\x1b[1A", "nginx?[2K?[1A"},
		{"screen clear", "\x1b[2J\x1b[H", "?[2J?[H"},
		{"bare escape", "\x1b", "?"},
		{"backspace overwrite", "OK\x08\x08NO", "OK??NO"},
		{"bell", "\x07alert", "?alert"},
		{"del", "x\x7f", "x?"},
		{"c1 control (NEL)", "x\u0085y", "x?y"},
		{"tab", "a\tb", "a?b"},
		{"invalid utf-8", "caf\xff", "caf?"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := firstLine([]byte(tt.in)); got != tt.want {
				t.Errorf("firstLine(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestFirstLineNeverEmitsControlCharacters(t *testing.T) {
	// The property, stated once, independent of the table above: whatever the
	// far end sends, nothing a terminal would interpret comes back out.
	inputs := []string{
		"\x1b]0;title\x07",      // OSC window-title set
		"\x1b[38;2;255;0;0mred", // truecolour SGR
		"a\rb\nc",               // CR/LF
		strings.Repeat("\x1b", 256),
		"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0b\x0c\x0e\x0f",
	}
	for _, in := range inputs {
		got := firstLine([]byte(in))
		for i, r := range got {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
				t.Errorf("firstLine(%q) leaked control rune %#U at %d", in, r, i)
			}
		}
	}
}

func FuzzFirstLine(f *testing.F) {
	for _, s := range []string{"SSH-2.0-OpenSSH_9.6\r\n", "\x1b[2J", "", "\x00"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		got := firstLine(b)
		for _, r := range got {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
				t.Errorf("control rune %#U escaped from %q", r, b)
			}
		}
		if strings.ContainsAny(got, "\r\n") {
			t.Errorf("firstLine returned more than one line: %q", got)
		}
	})
}

// A plant network renders its most important devices as anonymous open ports
// without these. Naming costs nothing and sends nothing.
func TestIndustrialPortsAreNamed(t *testing.T) {
	want := map[int]string{
		102: "s7comm", 502: "modbus", 1911: "niagara-fox", 2222: "ethernet-ip",
		4840: "opcua", 5007: "melsec", 5094: "hart-ip", 9600: "omron-fins",
		20000: "dnp3", 34962: "profinet-rt", 44818: "ethernet-ip", 47808: "bacnet",
	}
	for port, name := range want {
		if got := wellKnown[port]; got != name {
			t.Errorf("wellKnown[%d] = %q, want %q", port, got, name)
		}
		if !IsOT(port) {
			t.Errorf("IsOT(%d) = false — the name table and the OT set disagree", port)
		}
	}
}

// IsOT must not claim ordinary IT ports; callers use it to decide whether a host
// looks like plant equipment.
func TestIsOTRejectsITPorts(t *testing.T) {
	for _, p := range []int{22, 80, 443, 3306, 5432, 8080} {
		if IsOT(p) {
			t.Errorf("IsOT(%d) = true for an ordinary IT port", p)
		}
	}
}
