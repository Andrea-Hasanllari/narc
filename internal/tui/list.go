package tui

// cursor is a selection and a scroll position over a list of n rows.
//
// Every panel used to carry its own copy of "selected int" and its own window
// arithmetic, and each copy had the same three faults: the only keys were up
// and down, the window pinned the selection to the last visible row so moving
// up scrolled the whole table at once, and the selection was a bare index — so
// when the list behind it was filtered, re-sorted or refreshed, the highlight
// either slid onto a different row or pointed past the end and vanished.
//
// The first two are fixed here. The third is fixed by the panels: each keeps
// the *identity* of the selected row (an IP, a socket's addresses) and calls
// seek after anything that can reorder the list.
type cursor struct {
	sel int // selected row
	off int // first visible row
}

// clamp keeps the selection inside a list of n rows.
func (c *cursor) clamp(n int) {
	if c.sel >= n {
		c.sel = n - 1
	}
	if c.sel < 0 {
		c.sel = 0
	}
}

// seek moves the selection to row i, or clamps when the row it was following
// is no longer in the list (i < 0).
func (c *cursor) seek(i, n int) {
	if i >= 0 {
		c.sel = i
	}
	c.clamp(n)
}

// key applies a navigation key to a list of n rows shown page at a time, and
// reports whether it was one. The bindings are the ones every pager and every
// other TUI already taught the user.
func (c *cursor) key(k string, n, page int) bool {
	if page < 1 {
		page = 1
	}
	switch k {
	case "up", "k":
		c.sel--
	case "down", "j":
		c.sel++
	case "pgup", "ctrl+b":
		c.sel -= page
	case "pgdown", "ctrl+f", " ":
		c.sel += page
	case "ctrl+u":
		c.sel -= page / 2
	case "ctrl+d":
		c.sel += page / 2
	case "home", "g":
		c.sel = 0
	case "end", "G":
		c.sel = n - 1
	default:
		return false
	}
	c.clamp(n)
	return true
}

// window returns the half-open range of rows to draw in height lines, scrolling
// only as far as needed to keep the selection on screen. The offset is state,
// not derived from the selection, which is what lets the cursor move within the
// page instead of dragging the page with it.
func (c *cursor) window(n, height int) (start, end int) {
	if height < 1 {
		height = 1
	}
	c.clamp(n)
	if c.sel < c.off {
		c.off = c.sel
	}
	if c.sel >= c.off+height {
		c.off = c.sel - height + 1
	}
	if c.off > n-height {
		c.off = n - height
	}
	if c.off < 0 {
		c.off = 0
	}
	end = c.off + height
	if end > n {
		end = n
	}
	return c.off, end
}

// col is one column of a table whose width is decided at draw time.
type col struct {
	title string
	w     int // 0 = dropped at this terminal width
}

// fitColumns shrinks or drops columns until the row fits in avail cells.
//
// steps is the order of sacrifice: each names a column and the width to cut it
// to (0 drops it), and they are applied in order only until the row fits. That
// order is the design — it says which fact is worth the least — so it lives
// with each table rather than in a general "shrink the widest" rule, which
// would happily squeeze out the flags column to keep a MAC address.
func fitColumns(cols []col, avail int, steps []struct {
	col int
	w   int
}) []col {
	out := append([]col(nil), cols...)
	width := func() int {
		total, shown := 0, 0
		for _, c := range out {
			if c.w > 0 {
				total += c.w
				shown++
			}
		}
		if shown > 1 {
			total += shown - 1 // single-space separators
		}
		return total
	}
	for _, s := range steps {
		if width() <= avail {
			break
		}
		if out[s.col].w > s.w {
			out[s.col].w = s.w
		}
	}
	return out
}

// joinCols renders cells into the columns that survived, skipping dropped ones.
func joinCols(cols []col, cells []string) string {
	out := make([]byte, 0, 128)
	first := true
	for i, c := range cols {
		if c.w == 0 {
			continue
		}
		if !first {
			out = append(out, ' ')
		}
		first = false
		out = append(out, cells[i]...)
	}
	return string(out)
}
