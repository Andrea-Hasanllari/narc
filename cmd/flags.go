package cmd

import (
	"errors"
	"flag"
	"fmt"
	"strings"
)

// rejectIgnoredFlags fails when the user typed a flag that mode has no way to
// honour, naming each one and what to do instead.
//
// This is ⑩. Accepting a flag and then silently dropping it is worse than
// refusing it: `narc db pg --watch --json` used to open a TUI, and anyone who
// piped it walked away believing they had JSON. A tool that ignores what you
// typed is a tool you stop trusting.
//
// Only flags with no sensible reading in the mode belong here. Where a flag
// *does* mean something — `--flagged` with `conns --watch` is just the panel's
// flagged-only view — the right fix is to honour it, not to refuse it.
//
// It keys off fs.Visit, which reports only flags that actually appeared on the
// command line, so a default value can never trip this. Visit walks in lexical
// order, which makes the message order deterministic.
func rejectIgnoredFlags(fs *flag.FlagSet, mode string, ignored map[string]string) error {
	var msgs []string
	fs.Visit(func(f *flag.Flag) {
		if advice, ok := ignored[f.Name]; ok {
			msgs = append(msgs, fmt.Sprintf("--%s does nothing with %s — %s", f.Name, mode, advice))
		}
	})
	if len(msgs) == 0 {
		return nil
	}
	// main prints "narc: %v"; the continuation lines indent under that prefix.
	return errors.New(strings.Join(msgs, "\n      "))
}

// atLeastOne rejects a threshold of zero or less. Every conns threshold is a
// "flag it at or above this count" comparison, so 0 flags every process that
// has none of the thing — a report where everything is an anomaly, which is the
// same as no report at all.
func atLeastOne(name string, v int) error {
	if v < 1 {
		return fmt.Errorf("--%s must be at least 1 (got %d): it is a count to flag at or above, so anything lower flags every process", name, v)
	}
	return nil
}
