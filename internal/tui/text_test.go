package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
)

// pad must produce exactly w terminal cells — the property every column in
// every narc table depends on. ⑨: it used to count runes, so a two-cell CJK
// character consumed one unit of budget and pushed the row one column right.
func TestPad(t *testing.T) {
	const (
		red   = "\x1b[38;5;203m"
		reset = "\x1b[0m"
	)
	tests := []struct {
		name string
		in   string
		w    int
		want string // "" = only check the width property
	}{
		{name: "short ASCII pads", in: "eth0", w: 8, want: "eth0    "},
		{name: "exact fit is untouched", in: "eth0", w: 4, want: "eth0"},
		{name: "long ASCII truncates with an ellipsis", in: "verylonghostname", w: 8, want: "verylon…"},
		{name: "zero width is empty", in: "eth0", w: 0, want: ""},
		{name: "negative width is empty", in: "eth0", w: -3, want: ""},
		{name: "width one has no room for both", in: "eth0", w: 1, want: "e"},
		{name: "empty input", in: "", w: 3, want: "   "},

		// Each of these is two cells wide per character, so three of them fill
		// six columns and the pad must be four spaces, not three.
		{name: "CJK counts two cells each", in: "日本語", w: 10, want: "日本語    "},
		{name: "CJK exact fit", in: "日本語", w: 6, want: "日本語"},
		// Cutting before a double-width character leaves a one-cell hole that
		// truncation alone won't fill.
		{name: "CJK truncation still fills the row", in: "日本語です", w: 6},
		{name: "emoji counts two cells", in: "🔥🔥", w: 6, want: "🔥🔥  "},

		// Styled input: the escapes are zero-width and must survive intact.
		{name: "styled short pads by visible width", in: red + "up" + reset, w: 5},
		{name: "styled long truncates", in: red + "CLOSE_WAIT" + reset, w: 6},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := pad(tc.in, tc.w)
			if tc.want != "" && got != tc.want {
				t.Errorf("pad(%q, %d) = %q, want %q", tc.in, tc.w, got, tc.want)
			}
			wantW := tc.w
			if wantW < 0 {
				wantW = 0
			}
			if w := ansi.StringWidth(got); w != wantW {
				t.Errorf("pad(%q, %d) is %d cells wide, want %d (got %q)", tc.in, tc.w, w, wantW, got)
			}
		})
	}
}

// A truncated escape sequence leaks its tail into the terminal as literal
// garbage, so pad must never cut one in half.
func TestPadNeverSeversAnEscape(t *testing.T) {
	styled := "\x1b[38;5;203mCLOSE_WAIT\x1b[0m \x1b[38;5;214mSYN_SENT\x1b[0m"
	for w := 1; w <= ansi.StringWidth(styled)+4; w++ {
		got := pad(styled, w)
		// Every ESC must begin a sequence that is terminated within the string.
		for i := 0; i < len(got); i++ {
			if got[i] != '\x1b' {
				continue
			}
			rest := got[i:]
			if !strings.HasPrefix(rest, "\x1b[") {
				t.Fatalf("pad(_, %d) left a bare ESC: %q", w, got)
			}
			if !strings.ContainsAny(rest[2:], "m") {
				t.Fatalf("pad(_, %d) severed an escape sequence: %q", w, got)
			}
		}
	}
}

// ⑧ The selected row is the one whose semantics you most need to see. narc used
// to run stripANSI over it, so arrowing onto a row killed exactly the red
// CLOSE_WAIT flag you were arrowing towards.
func TestHighlightKeepsForegroundColour(t *testing.T) {
	const (
		on    = "\x1b[48;5;236m"
		off   = "\x1b[0m"
		red   = "\x1b[38;5;203m"
		green = "\x1b[38;5;42m"
	)
	line := green + "●" + off + " 10.0.0.5 " + red + "CLOSE_WAIT" + off

	got := highlightWith(line, 40, on, off)

	if !strings.Contains(got, red) {
		t.Errorf("highlight dropped the red flag colour: %q", got)
	}
	if !strings.Contains(got, green) {
		t.Errorf("highlight dropped the green status dot: %q", got)
	}
	// The background must be re-armed after every reset, or it stops partway
	// across the row.
	if n := strings.Count(got, on); n != strings.Count(got, off) {
		t.Errorf("background armed %d times but reset %d times — it will stop mid-row: %q",
			n, strings.Count(got, off), got)
	}
	if !strings.HasPrefix(got, on) {
		t.Errorf("highlight must open with the background: %q", got)
	}
	if !strings.HasSuffix(got, off) {
		t.Errorf("highlight must close with a reset, or the background bleeds into the next row: %q", got)
	}
	if w := ansi.StringWidth(got); w != 40 {
		t.Errorf("highlighted row is %d cells, want 40 — the background wouldn't span the row", w)
	}
}

func TestHighlightWithoutColour(t *testing.T) {
	// A profile with no colour (piped output, TERM=dumb): nothing to re-arm,
	// and the row must not gain stray bytes.
	got := highlightWith("10.0.0.5 up", 20, "", "")
	if got != "10.0.0.5 up         " {
		t.Errorf("got %q, want a plain padded row", got)
	}
}

func TestHighlightUnknownWidth(t *testing.T) {
	// Before the first WindowSizeMsg m.width is 0, so highlight is called with
	// -1. The row must render as-is rather than vanishing.
	const on, off = "\x1b[48;5;236m", "\x1b[0m"
	got := highlightWith("10.0.0.5", -1, on, off)
	if ansi.Strip(got) != "10.0.0.5" {
		t.Errorf("got %q, want the row intact", got)
	}
}

func TestRTTStringNeverZero(t *testing.T) {
	for _, c := range []struct {
		d, unit time.Duration
		want    string
	}{
		{4 * time.Microsecond, 100 * time.Microsecond, "<100µs"},
		{40 * time.Microsecond, 10 * time.Microsecond, "40µs"},
		{1234 * time.Microsecond, 100 * time.Microsecond, "1.23ms"},
		{485620 * time.Microsecond, 10 * time.Microsecond, "486ms"}, // F50: three figures, not 485.62ms
		{76123 * time.Microsecond, 10 * time.Microsecond, "76.1ms"},
		{0, 100 * time.Microsecond, "0s"}, // no reply is not "<100µs"
	} {
		if got := rttString(c.d, c.unit); got != c.want {
			t.Errorf("rttString(%v, %v) = %q, want %q", c.d, c.unit, got, c.want)
		}
	}
}

// TUI-06: at 80 columns the conns footer used to lose "? help" and "q quit",
// which came last. They are dropped last now, and the line still fits.
func TestFitHintsKeepsHelpAndQuit(t *testing.T) {
	keys := []string{"enter inspect", "v by app", "a flagged-only", "/ filter", "s sort:process", "t time-wait", "p pause", "? help", "q quit"}
	for _, w := range []int{79, 60, 40, 20, 12} {
		got := fitHints(keys, w)
		if ansi.StringWidth(got) > w {
			t.Errorf("w=%d: %q is %d cells", w, got, ansi.StringWidth(got))
		}
		if w >= 20 && (!strings.Contains(got, "? help") || !strings.Contains(got, "q quit")) {
			t.Errorf("w=%d: %q lost ? help or q quit", w, got)
		}
	}
	if got := fitHints(keys, 0); !strings.HasSuffix(got, "? help   q quit") {
		t.Errorf("unbounded: %q", got)
	}
}
