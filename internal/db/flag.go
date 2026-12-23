package db

import (
	"fmt"

	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// flag adds a red flag that has a remedy of its own. The others are about
// sessions, and Remedy knows what to do with those.
func (r *Report) flag(text, remedy string) {
	r.Flags = append(r.Flags, text)
	if r.remedies == nil {
		r.remedies = map[string]string{}
	}
	r.remedies[text] = remedy
}

// flagBlocking adds the flag for a lock queue, when there is one.
func (r *Report) flagBlocking() {
	if f := r.blockingFlag(); f != "" {
		r.Flags = append(r.Flags, f)
	}
}

func (r *Report) blockingFlag() string {
	if len(r.Blocking) == 0 {
		return ""
	}
	waiting := 0
	for _, s := range r.Sessions {
		for _, f := range s.Flags {
			if f == "blocked" {
				waiting++
			}
		}
	}
	return fmt.Sprintf("%s (%s waiting)",
		words.Count(len(r.Blocking), "blocking edge"), words.Count(waiting, "session"))
}

// Blocks reports whether this flag is the lock queue: queries stopped right now,
// and so critical. Looking for the word "blocking" is not enough, since a flag
// can hold a replica's name or a server's error text (F98).
func (r *Report) Blocks(flag string) bool { return flag != "" && flag == r.blockingFlag() }

// Remedy is what to do about a flag.
func (r *Report) Remedy(flag string) string {
	if s := r.remedies[flag]; s != "" {
		return s
	}
	return "inspect and pick a victim: narc db " + string(r.Engine) + " --watch"
}
