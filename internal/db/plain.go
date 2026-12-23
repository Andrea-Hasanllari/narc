package db

import (
	"context"
	"strings"
	"unicode"
)

// plainCollector makes every string in a report safe to print.
//
// All of them are somebody else's text. A query, an application name or a
// transaction ID is whatever the client chose to send, so any user of the
// database could put `ESC ]0;…` in a comment and have it reach the terminal of
// whoever ran `narc db` during the incident: retitle the window, repaint lines
// narc never wrote, or on some terminals fill the clipboard (F69). It sits
// around every engine, so a new one can't forget it.
type plainCollector struct{ Collector }

func (c plainCollector) Collect(ctx context.Context) (*Report, error) {
	r, err := c.Collector.Collect(ctx)
	if r != nil {
		r.plain()
	}
	return r, err
}

func (r *Report) plain() {
	each := func(fields ...*string) {
		for _, f := range fields {
			*f = plainText(*f)
		}
	}
	each(&r.Server, &r.Version)
	for i := range r.Sessions {
		s := &r.Sessions[i]
		each(&s.User, &s.DB, &s.Client, &s.App, &s.State, &s.Wait, &s.Query)
	}
	for i := range r.Blocking {
		b := &r.Blocking[i]
		each(&b.Blocker, &b.Blocked, &b.BlockerType)
	}
	for i := range r.Replicas {
		p := &r.Replicas[i]
		each(&p.Client, &p.App, &p.State)
	}
	for i := range r.IdleSlots {
		s := &r.IdleSlots[i]
		each(&s.Name, &s.Type, &s.WALStatus)
	}
	for i := range r.Prepared {
		x := &r.Prepared[i]
		each(&x.GID, &x.Owner, &x.DB)
	}
	for i := range r.NotChecked {
		g := &r.NotChecked[i]
		each(&g.What, &g.Why, &g.Fix)
	}
	for i, f := range r.Flags {
		each(&r.Flags[i])
		if remedy, ok := r.remedies[f]; ok {
			r.remedies[r.Flags[i]] = plainText(remedy)
		}
	}
}

// plainText drops control characters, the escape that starts a terminal
// sequence among them, and the invisible marks that reorder text on screen.
// Letters of every script stay.
func plainText(s string) string {
	return strings.Map(func(c rune) rune {
		switch {
		case c == '\n' || c == '\t':
			return ' '
		case unicode.IsControl(c), unicode.Is(unicode.Bidi_Control, c), c == unicode.ReplacementChar:
			return -1
		}
		return c
	}, strings.ToValidUTF8(s, ""))
}
