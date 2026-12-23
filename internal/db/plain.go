package db

import (
	"context"

	"github.com/Andrea-Hasanllari/narc/internal/plain"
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
			*f = plain.Text(*f)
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
			r.remedies[r.Flags[i]] = plain.Text(remedy)
		}
	}
}
