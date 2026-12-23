// Package plain makes text that somebody else wrote safe to print.
//
// A database user, a device on the LAN, a certificate or a remote host chooses
// what goes into a name or an error, and narc prints it into the terminal of
// whoever is handling the incident. `ESC ]0;…` in it can retitle the window,
// repaint lines narc never wrote, or on some terminals fill the clipboard (F69,
// F119). There is one rule for all of it, because four copies had four gaps.
package plain

import (
	"strings"
	"unicode"
)

// Text returns s as one line without control characters, the escape that starts
// a terminal sequence among them, and without the invisible marks that reorder
// text on screen. Letters of every script stay.
func Text(s string) string {
	return strings.Map(func(c rune) rune {
		if c == '\n' || c == '\t' {
			return ' '
		}
		return drop(c)
	}, strings.ToValidUTF8(s, ""))
}

// Lines is Text for text whose lines and columns matter.
func Lines(s string) string {
	return strings.Map(func(c rune) rune {
		if c == '\n' || c == '\t' {
			return c
		}
		return drop(c)
	}, strings.ToValidUTF8(s, ""))
}

// Hidden reports whether c steers the terminal or the order of the text, and
// would not be seen.
func Hidden(c rune) bool {
	return unicode.IsControl(c) || unicode.Is(unicode.Bidi_Control, c)
}

func drop(c rune) rune {
	if Hidden(c) || c == unicode.ReplacementChar {
		return -1
	}
	return c
}

// Cut shortens s to at most n characters, the last one "…" when something is
// gone. Cutting at a byte splits a character in half.
func Cut(s string, n int) string {
	if r := []rune(s); n > 0 && len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
