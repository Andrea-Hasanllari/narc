package tui

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/x/ansi"
)

// Column layout, measured in terminal cells rather than in bytes or runes.
//
// Two things make that non-obvious, and narc got both wrong:
//
//   - A rune is not a cell (⑨). CJK and emoji occupy two columns, combining
//     marks occupy none. NetBIOS names on a real corporate LAN are full of the
//     first kind, so counting runes misaligned every column to the right of the
//     hostname on exactly the networks narc exists to survey.
//   - An escape sequence occupies no cells at all, and must never be cut in
//     half: a severed CSI leaks its tail into the terminal as literal garbage.
//
// ansi.StringWidth and ansi.Truncate handle both, and were already in the build
// underneath lipgloss. What they replace is a hand-rolled stripANSI that
// understood only ESC…m and measured what was left with len([]rune(s)).

// pad fits s to exactly w cells, truncating with an ellipsis or right-padding
// with spaces. It is safe on already-styled strings.
func pad(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if ansi.StringWidth(s) > w {
		tail := "…"
		if w == 1 {
			tail = "" // no room for both a character and the ellipsis
		}
		s = ansi.Truncate(s, w, tail)
	}
	// Truncation can land short of w — cutting before a double-width character
	// leaves a one-cell gap — so pad unconditionally afterwards.
	if n := w - ansi.StringWidth(s); n > 0 {
		s += strings.Repeat(" ", n)
	}
	return s
}

// highlight paints the selection background across a row *without* discarding
// the row's own colours (⑧). The selected row is the one whose semantics you
// most need to see: its red anomaly flags, its `ptr?` warning, its status dot.
// narc used to strip all of them the moment you arrowed onto the row.
//
// lipgloss cannot do this to an already-rendered line, which is why the old
// code stripped first: each styled segment ends in a reset, and that reset
// clears the background for everything after it. So re-arm the background after
// every reset the row contains. w ≤ 0 means the width isn't known yet (no
// WindowSizeMsg has arrived), in which case the background stops at the text.
func highlight(line string, w int) string {
	on, off := selSeq()
	return highlightWith(line, w, on, off)
}

func highlightWith(line string, w int, on, off string) string {
	if w > 0 {
		line = pad(line, w)
	}
	if on == "" { // profile has no colour (piped, TERM=dumb) — nothing to re-arm
		return line
	}
	return on + strings.ReplaceAll(line, off, off+on) + off
}

// selSeq returns the exact escape sequences lipgloss emits for cSelBg on this
// terminal, extracted from a render rather than hardcoded so that a profile
// with no colour, or one that degrades 256-colour down to ANSI16, still gets
// bytes matching the rest of the UI. Resolved on first use, not at init:
// Bubble Tea settles the colour profile when the program starts, which is after
// package initialisation but before anything calls View.
var selSeq = sync.OnceValues(func() (on, off string) {
	const sentinel = "narc"
	r := cSelBg.Render(sentinel)
	i := strings.Index(r, sentinel)
	if i < 0 {
		return "", ""
	}
	return r[:i], r[i+len(sentinel):]
})

// clampFrame is the last thing every View does: no line wider than the
// terminal, no frame taller than it.
//
// Each view budgets its own rows and columns, and this is not a substitute for
// that — a clipped column is still a lost column. It exists because the cost
// of being one cell over is out of proportion: the line wraps, the frame grows
// by a row, and on an alternate screen that pushes the header off the top. When
// a frame is too tall the last line is kept, because that is the key hints.
func clampFrame(frame string, w, h int) string {
	if w <= 0 || h <= 0 {
		return frame // size not known yet
	}
	lines := strings.Split(strings.TrimRight(frame, "\n"), "\n")
	if len(lines) > h {
		last := lines[len(lines)-1]
		lines = append(lines[:h-1], last)
	}
	for i, ln := range lines {
		if ansi.StringWidth(ln) > w {
			lines[i] = ansi.Truncate(ln, w, "…")
		}
	}
	return strings.Join(lines, "\n")
}

// textWidth is the width of s in terminal cells, ignoring escape codes.
func textWidth(s string) int { return ansi.StringWidth(s) }

// rttString shows a round trip to three significant figures — 40µs, 485µs,
// 8.49ms, 76.1ms, 486ms — and says "<100µs" rather than "0s" below floor. The
// local host answers in a few microseconds, and "0s" read as a measurement of
// nothing (TUI-07). Truncating to a fixed unit instead put 485.62ms, 99ms and
// 8.49ms in one column (F50).
func rttString(d, floor time.Duration) string {
	if d > 0 && d < floor {
		return "<" + floor.String()
	}
	ms := float64(d) / float64(time.Millisecond)
	switch {
	case d <= 0:
		return "0s"
	case d < time.Millisecond:
		return fmt.Sprintf("%dµs", d.Microseconds())
	case ms < 10:
		return fmt.Sprintf("%.2fms", ms)
	case ms < 100:
		return fmt.Sprintf("%.1fms", ms)
	case ms < 1000:
		return fmt.Sprintf("%.0fms", ms)
	}
	return fmt.Sprintf("%.2fs", d.Seconds())
}

// RTT is rttString for the plain tables outside the TUI, so `narc subnet`
// into a pipe reads the same numbers as the panel.
func RTT(d, floor time.Duration) string { return rttString(d, floor) }
