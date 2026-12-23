package cmd

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/charmbracelet/x/term"
)

// ExitUsage is the exit status for a mistake in how narc was called (sysexits'
// EX_USAGE). It is deliberately none of the verdict codes: doctor's 1 means
// "warnings" and why's 2 means "broken", and a cron job with a typo'd flag used
// to report a degraded network every night.
const ExitUsage = 64

// ExitFailed is the exit status for "narc could not do the job": no baseline to
// compare against, a file it could not write, a socket table it could not read
// (sysexits' EX_UNAVAILABLE). It used to be 1, which is a verdict: a `narc
// drift` whose sweep failed exited exactly like one that had found drift.
const ExitFailed = 69

// UsageError is a mistake in how narc was called: an unknown flag, a missing or
// extra argument, flags that contradict each other. main prints it on one line,
// points at the command's --help, and exits ExitUsage.
type UsageError struct{ Err error }

func (e UsageError) Error() string { return e.Err.Error() }
func (e UsageError) Unwrap() error { return e.Err }

// usagef builds a UsageError.
func usagef(format string, a ...any) error {
	return UsageError{fmt.Errorf(format, a...)}
}

// helpOut is where usage text goes. Help that was asked for (-h, --help,
// `narc help <cmd>`) is the command's output, so it goes to stdout and
// `narc why --help | less` works; usage printed alongside a mistake stays on
// stderr with the mistake.
var helpOut io.Writer = os.Stderr

// HelpRequested sends usage text to stdout. main calls it for `narc help` and
// `narc --help`; parseFlags calls it when a command's flags ask for help.
func HelpRequested() { helpOut = os.Stdout }

// isHelpArg reports whether a is one of the spellings of "help" the flag
// package accepts.
func isHelpArg(a string) bool {
	switch a {
	case "-h", "-help", "--help", "--h":
		return true
	}
	return false
}

// parseFlags is fs.Parse with narc's two rules for usage text. Asked for, it
// goes to stdout. On a mistake it is not printed at all: the flag package
// would print the error, then the whole usage, and main would print the error
// again underneath — forty lines to say "no such flag". main prints the one
// line and the --help pointer instead.
func parseFlags(fs *flag.FlagSet, args []string) error {
	usage := fs.Usage
	fs.Usage = func() {}
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	fs.Usage = usage
	switch {
	case errors.Is(err, flag.ErrHelp):
		HelpRequested()
		if usage != nil {
			usage()
		}
		return err
	case err != nil:
		return UsageError{err}
	}
	return nil
}

// printFlags lists a command's flags the way narc's own documentation writes
// them: two dashes, one aligned column, defaults in parentheses.
//
// flag.PrintDefaults prints `-json` and breaks each description onto a
// tab-indented second line. Both are correct Go and neither matches a single
// example in the README, so the help read as if it belonged to a different
// program from the one being described.
func printFlags(fs *flag.FlagSet) {
	type row struct{ left, usage string }
	var rows []row
	width := 0
	fs.VisitAll(func(f *flag.Flag) {
		arg, usage := flag.UnquoteUsage(f)
		left := "--" + f.Name
		if len(f.Name) == 1 {
			left = "-" + f.Name
		}
		if arg != "" {
			left += " <" + arg + ">"
		}
		if d := f.DefValue; d != "" && d != "false" && d != "0" && d != "0s" {
			usage += " (default " + d + ")"
		}
		rows = append(rows, row{left, usage})
		if len(left) > width {
			width = len(left)
		}
	})
	for _, r := range rows {
		fmt.Fprintf(helpOut, "  %-*s  %s\n", width, r.left, r.usage)
	}
}

// stdoutIsTTY reports whether narc is writing to a terminal. A panel needs one;
// a pipe or a file gets the plain report instead of a screen of escape codes or
// — as it used to be — an error about /dev/tty.
//
// A variable so a test can stand in for a terminal it does not have.
//
// It asks the terminal, not the file mode: /dev/null is a character device too,
// and a sweep from cron with its output sent there failed on /dev/tty (F133).
var stdoutIsTTY = func() bool { return term.IsTerminal(os.Stdout.Fd()) }

// OnTerminal is stdoutIsTTY for main.
func OnTerminal() bool { return stdoutIsTTY() }

// needTTY is the refusal for a live panel with nowhere to draw.
func needTTY(what, instead string) error {
	return usagef("%s is a live panel and stdout is not a terminal — %s", what, instead)
}

// Nearest returns the candidate closest to typo, or "" when nothing is close
// enough to be worth suggesting. "Close" is at most two edits and no more than
// half the word, so `docter` finds `doctor` and `xyz` finds nothing; a single
// letter could be anything and is never guessed at.
func Nearest(typo string, candidates []string) string {
	sort.Strings(candidates) // a tie resolves the same way on every run
	best, bestD := "", 3
	for _, c := range candidates {
		if d := editDistance(typo, c); d < bestD && d*2 <= len(c) && len(typo) > 1 {
			best, bestD = c, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// parseInterleaved parses flags that may appear before or after the positional
// arguments, and returns the positionals. The flag package stops at the first
// non-flag, so `narc baseline save known-good --note x` would otherwise leave
// --note unparsed.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	rest := args
	for {
		if err := parseFlags(fs, rest); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}
}

// parseNoArgs is parseFlags for a command that takes no argument. One that was
// dropped changed the answer: `narc doctor db01` was about this host, and
// `narc snapshots purge --yes 10.0.0.0/24` deleted every network (F131).
// instead says what to type for what was probably meant.
func parseNoArgs(fs *flag.FlagSet, args []string, instead string) error {
	positional, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(positional) > 0 {
		return usagef("it takes no argument, and got %q — %s", strings.Join(positional, " "), instead)
	}
	return nil
}

// nameArg reconciles a name given as a positional with the same name given as
// a flag. Either works; both must agree; anything more is refused rather than
// dropped — dropping it is how `narc baseline save known-good` used to save,
// and later compare against, a baseline called "default".
func nameArg(positional []string, fs *flag.FlagSet, flagName string) (string, error) {
	v := fs.Lookup(flagName).Value.String()
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == flagName })
	switch {
	case len(positional) == 0:
		return v, nil
	case len(positional) > 1:
		return "", usagef("one name at a time — got %s", strings.Join(positional, ", "))
	case set && positional[0] != v:
		return "", usagef("two names given: %q and --%s %q — pick one", positional[0], flagName, v)
	}
	return positional[0], nil
}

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
	// main prints "narc <cmd>: %v"; the continuation lines are indented six spaces.
	return UsageError{errors.New(strings.Join(msgs, "\n      "))}
}

// atLeastOne rejects a threshold of zero or less. Every conns threshold is a
// "flag it at or above this count" comparison, so 0 flags every process that
// has none of the thing — a report where everything is an anomaly, which is the
// same as no report at all.
func atLeastOne(name string, v int) error {
	if v < 1 {
		return usagef("--%s must be at least 1 (got %d): it is a count to flag at or above, so anything lower flags every process", name, v)
	}
	return nil
}

// subFlags ends a parent command's usage with the flags of the subcommand that
// was asked for help, so `narc baseline save --help` shows --host and --note
// instead of only the overview.
func subFlags(fs *flag.FlagSet) {
	has := false
	fs.VisitAll(func(*flag.Flag) { has = true })
	if !has {
		return
	}
	fmt.Fprintf(helpOut, "flags for %s:\n", fs.Name())
	printFlags(fs)
}
