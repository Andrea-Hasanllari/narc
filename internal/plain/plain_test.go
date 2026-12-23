package plain

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// ESC, BEL, the one-character CSI, a right-to-left override, broken UTF-8.
const hostile = "a\x1b]0;OWNED\x07\u009b31mb\u202e\xffé"

func TestTextLeavesNothingThatSteersATerminal(t *testing.T) {
	if got, want := Text(hostile+"\n\tz"), "a]0;OWNED31mbé  z"; got != want {
		t.Errorf("Text = %q, want %q", got, want)
	}
	if got, want := Lines("a\x1b[2J\n\tb"), "a[2J\n\tb"; got != want {
		t.Errorf("Lines = %q, want %q", got, want)
	}
}

func TestCutCountsCharacters(t *testing.T) {
	if got := Cut(strings.Repeat("é", 9), 5); got != "éééé…" {
		t.Errorf("got %q", got)
	}
	if got := Cut("short", 5); got != "short" {
		t.Errorf("got %q", got)
	}
}

func FuzzText(f *testing.F) {
	f.Add(hostile)
	f.Add("select 1 -- 日本語")
	f.Fuzz(func(t *testing.T, s string) {
		for _, clean := range []func(string) string{Text, Lines} {
			got := clean(s)
			bad := strings.ContainsFunc(got, func(c rune) bool { return Hidden(c) && c != '\n' && c != '\t' })
			if !utf8.ValidString(got) || bad {
				t.Errorf("%q became %q", s, got)
			}
			if clean(got) != got {
				t.Errorf("not stable on %q", s)
			}
		}
	})
}
