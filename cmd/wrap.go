package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/term"
)

// termWidth is the width to wrap prose to, or 0 for "don't wrap".
//
// Verdicts and remedies are single sentences of up to 200 characters. Printed
// as one line, a terminal breaks them wherever the edge falls — mid-word, at
// column 0 — which turns narc's most important line into the hardest one to
// read. Output to a pipe or a file is left as one line per sentence, which is
// what grep and a ticket want.
var termWidth = func() int {
	if !stdoutIsTTY() {
		return 0
	}
	w, _, err := term.GetSize(os.Stdout.Fd())
	if err != nil || w <= 0 {
		return 0
	}
	return w
}

// wrapLines breaks text at spaces so the first line fits first cells and the
// rest fit rest cells. A word longer than the line (a URL, an iptables
// command) is kept whole rather than split: copying it must still work.
func wrapLines(text string, first, rest int) []string {
	if first <= 0 || ansi.StringWidth(text) <= first {
		return []string{text}
	}
	var lines []string
	var cur strings.Builder
	limit := first
	for _, word := range strings.Split(text, " ") { // ASCII space only: a non-breaking one holds
		if word == "" {
			continue
		}
		ww := ansi.StringWidth(word)
		if cur.Len() > 0 && ansi.StringWidth(cur.String())+1+ww > limit {
			lines = append(lines, cur.String())
			cur.Reset()
			limit = rest
		}
		if cur.Len() > 0 {
			cur.WriteByte(' ')
		}
		cur.WriteString(word)
	}
	if cur.Len() > 0 {
		lines = append(lines, cur.String())
	}
	return lines
}

// printWrapped prints lead and then text in style st, wrapped to the terminal
// with continuation lines indented under the start of the text. leadWidth is
// lead's width in cells (lead is usually styled, so it cannot be measured
// reliably once rendered).
func printWrapped(lead string, leadWidth int, text string, st lipgloss.Style) {
	w := termWidth()
	avail := w - leadWidth
	if w == 0 || avail < 30 {
		fmt.Printf("%s%s\n", lead, st.Render(text))
		return
	}
	for i, line := range wrapLines(text, avail, avail) {
		if i == 0 {
			fmt.Printf("%s%s\n", lead, st.Render(line))
			continue
		}
		fmt.Printf("%s%s\n", strings.Repeat(" ", leadWidth), st.Render(line))
	}
}
