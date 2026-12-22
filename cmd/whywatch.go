package cmd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/jsonout"
	"github.com/Andrea-Hasanllari/narc/internal/why"
)

// `narc why <t> --every 30s [--until-change] [--exec CMD]` (WHY-02, F27).
//
// The intermittent fault is the one that is gone by the time someone types the
// command. This re-walks on an interval and speaks only when the answer
// changes — the exit code, the culprit, or any layer's status, never a
// measurement — so it can sit in a terminal, a tmux pane or a systemd unit for
// a day and its output is the list of moments something broke or came back.

// watchSpec is the parsed --every / --until-change / --exec trio.
type watchSpec struct {
	every       time.Duration
	untilChange bool
	exec        string
	json        bool
}

// minEvery keeps a watch from becoming a load generator against the target.
const minEvery = time.Second

func (w watchSpec) validate() error {
	if w.every == 0 {
		if w.untilChange || w.exec != "" {
			return usagef("--until-change and --exec need --every, e.g. --every 30s")
		}
		return nil
	}
	if w.every < minEvery {
		return usagef("--every %s is too often; %s at least", w.every, minEvery)
	}
	return nil
}

// whyWatch runs the walk until interrupted (or, with --until-change, until the
// answer changes once) and returns the last walk's exit status.
func whyWatch(target why.Target, opts why.Options, w watchSpec) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tty := !w.json && stdoutIsTTY()
	status := &watchStatus{on: tty}
	var prev *why.Report
	var since time.Time
	for run := 1; ; run++ {
		start := time.Now()
		status.show(run, prev, since, "walking…")
		var live *whyLive
		if tty && prev == nil {
			live = newWhyLive(target.String())
			opts.Progress = live.update
		} else {
			opts.Progress = nil
		}
		rep := why.Run(ctx, target, opts)
		if live != nil {
			live.stop()
		}
		if ctx.Err() != nil {
			// An interrupted walk is not an answer; the last complete one is.
			status.clear()
			return exitFor(prev)
		}

		if prev == nil || rep.Answer() != prev.Answer() {
			status.clear()
			if err := w.report(rep, prev); err != nil {
				return err
			}
			if prev != nil && w.exec != "" {
				runHook(ctx, w, rep, prev)
			}
			if prev != nil && w.untilChange {
				return exitFor(rep)
			}
			prev, since = rep, rep.StartedAt
		}
		// Kept when a later walk stops short of the database: the password is
		// still wrong when the port comes back.
		if rep.LoginRefused != nil && opts.LoginRefused == nil {
			opts.LoginRefused = rep.LoginRefused
			status.clear()
			fmt.Fprintln(os.Stderr, "narc why: the database refused this login, so the watch won't try it again: "+
				"that is how accounts get locked.\n          The other layers are still walked. Start it again once the login is fixed.")
		}

		next := start.Add(w.every)
		for {
			left := time.Until(next)
			if left <= 0 {
				break
			}
			status.show(run, prev, since, "next in "+left.Round(time.Second).String())
			select {
			case <-ctx.Done():
				status.clear()
				return exitFor(prev)
			case <-time.After(min(left, time.Second)):
			}
		}
	}
}

func exitFor(r *why.Report) error {
	if r == nil {
		return ExitError{Code: 130}
	}
	if code := r.ExitCode(); code != 0 {
		return ExitError{Code: code}
	}
	return nil
}

// report prints one answer: the first walk, or a change. JSON is one report
// per change, back to back — `jq` reads the stream as it is.
func (w watchSpec) report(rep, prev *why.Report) error {
	if w.json {
		return writeJSON("why", rep)
	}
	stamp := rep.StartedAt.Format("15:04:05")
	if prev == nil {
		fmt.Printf("%s\n", dDim.Render(fmt.Sprintf("── %s · walking %s every %s; printing only when the answer changes",
			stamp, rep.Target, w.every)))
	} else {
		lasted := rep.StartedAt.Sub(prev.StartedAt).Round(time.Second)
		fmt.Printf("\n%s\n", dTitle.Render(fmt.Sprintf("── %s · changed: %s → %s (was %s for %s)",
			stamp, prev.Summary(), rep.Summary(), prev.Summary(), lasted)))
	}
	printWhy(rep)
	return nil
}

// runHook runs --exec through the shell with the change in its environment and
// the new report as JSON on stdin. Nothing from the report is pasted into the
// command line — a hostname or a TLS subject is data, never shell.
func runHook(ctx context.Context, w watchSpec, rep, prev *why.Report) {
	limit := max(w.every, time.Minute)
	hctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	c := exec.CommandContext(hctx, "/bin/sh", "-c", w.exec)
	c.Env = append(os.Environ(),
		"NARC_WHY_TARGET="+rep.Target,
		"NARC_WHY_ANSWER="+rep.Summary(),
		"NARC_WHY_PREVIOUS="+prev.Summary(),
		"NARC_WHY_CULPRIT="+rep.Culprit,
		"NARC_WHY_VERDICT="+rep.Verdict,
		"NARC_WHY_EXIT="+strconv.Itoa(rep.ExitCode()),
		"NARC_WHY_PREVIOUS_EXIT="+strconv.Itoa(prev.ExitCode()),
	)
	if b, err := jsonout.Marshal(rep); err == nil {
		c.Stdin = bytes.NewReader(b)
	}
	// stdout stays the watch's own when it is JSON; the hook writes to stderr then.
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if w.json {
		c.Stdout = os.Stderr
	}
	if err := c.Run(); err != nil {
		if hctx.Err() == context.DeadlineExceeded {
			err = fmt.Errorf("killed after %s", limit)
		}
		fmt.Fprintf(os.Stderr, "narc: --exec: %v (the watch continues)\n", err)
	}
}

// watchStatus is the one line under the last answer that says the watch is
// still alive, rewritten in place. Only on a terminal: in a log it would be
// noise, and a pipe gets only the changes.
type watchStatus struct {
	on    bool
	shown bool
}

func (s *watchStatus) show(run int, prev *why.Report, since time.Time, what string) {
	if !s.on || prev == nil {
		return
	}
	line := fmt.Sprintf("  · %s · run %d · %s since %s · %s",
		time.Now().Format("15:04:05"), run, prev.Summary(), since.Format("15:04:05"), what)
	fmt.Printf("\r\x1b[K%s", dDim.Render(line))
	s.shown = true
}

func (s *watchStatus) clear() {
	if s.shown {
		fmt.Print("\r\x1b[K")
		s.shown = false
	}
}
