package db

import "strings"

// Gap is something this report could not look at. Both servers answer a user
// without monitoring rights with fewer rows, not with an error, so a report
// built from what came back called a blocked database healthy (F78).
type Gap struct {
	What string `json:"what"`          // what was not checked
	Why  string `json:"why"`           // the reason, naming the user
	Fix  string `json:"fix,omitempty"` // the statement that lets narc look
	// Blind: other users' sessions are hidden. Without them, "no red flags" is
	// not an answer.
	Blind bool `json:"blind"`
}

// Blind reports whether the server hid other users' sessions from narc.
func (r *Report) Blind() bool {
	for _, g := range r.NotChecked {
		if g.Blind {
			return true
		}
	}
	return false
}

// String is the gap on one line, for a verdict that has one line for it.
func (g Gap) String() string {
	s := g.What + " (" + g.Why + ")"
	if g.Fix != "" {
		s += " → " + g.Fix
	}
	return s
}

// refused is a gap for a query the server answered with an error.
func refused(what string, err error, fix string) Gap {
	return Gap{What: what, Why: err.Error(), Fix: fix}
}

// myAccount quotes what CURRENT_USER() returns, `narc@10.0.0.%`, for a GRANT.
func myAccount(current string) string {
	quote := func(s string) string {
		return "'" + strings.NewReplacer(`\`, `\\`, `'`, `''`).Replace(s) + "'"
	}
	i := strings.LastIndex(current, "@")
	if i < 0 {
		return quote(current)
	}
	return quote(current[:i]) + "@" + quote(current[i+1:])
}
