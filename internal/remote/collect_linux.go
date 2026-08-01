//go:build linux

// The transport and the remote path list live here rather than in remote.go for
// a boundary reason, not a technical one: this file names /proc and /sys paths,
// and PORTING.md's second rule keeps those out of untagged files so a local
// /proc read can never compile on a platform that has no /proc.
//
// The paths below are a slightly different case — they are strings *sent to a
// remote Linux host*, never opened here — but narrowing the lint to allow that
// would weaken it everywhere. narc is Linux-only by decision, so tagging costs
// nothing today. If narc ever wants to run *from* macOS purely as a collector
// for Linux targets, this is the file to revisit; see PORTING.md.
package remote

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// script is the remote side. It is deliberately POSIX sh with no here-docs, no
// arrays and no bashisms: the target may be a busybox appliance, a switch with
// a cut-down shell, or a hardened host with /bin/sh linked to dash.
//
// The %s is a per-run nonce. Framing on a random token rather than on a fixed
// delimiter means file content can never be mistaken for a frame header — these
// are /proc and /sys text files, but "it can't contain that string" is the kind
// of assumption that eventually meets a hostile hostname.
const script = `
N='%s'
emit() {
  if [ -r "$1" ]; then
    printf '%%sF %%s\n' "$N" "$1"
    cat "$1" 2>/dev/null
    printf '\n%%sE\n' "$N"
  elif [ -e "$1" ]; then
    printf '%%sX %%s\n' "$N" "$1"
  fi
}
printf '%%sH %%s\n' "$N" "$(hostname 2>/dev/null || echo unknown)"
for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 \
         /proc/net/arp /proc/net/route /etc/resolv.conf; do
  emit "$f"
done
for d in /sys/class/net/*; do
  [ -d "$d" ] || continue
  for f in type operstate carrier carrier_changes speed duplex mtu address flags; do
    emit "$d/$f"
  done
  for s in "$d"/statistics/*; do
    [ -f "$s" ] && emit "$s"
  done
done
printf '%%sD\n' "$N"
`

// Collect runs the remote side once and parses what came back.
func Collect(ctx context.Context, t Target, o Options) (*Collection, error) {
	if o.Timeout <= 0 {
		o.Timeout = DefaultOptions().Timeout
	}
	if o.Command == "" {
		o.Command = "ssh"
	}

	nonce, err := newNonce()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	args := append([]string{
		// Batch mode: fail rather than sit at a password prompt inside a tool
		// that may be running from cron. An operator who needs a password can
		// use an agent, or pass -o BatchMode=no through SSHArgs.
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
	}, o.SSHArgs...)
	args = append(args, string(t), "sh")

	cmd := exec.CommandContext(ctx, o.Command, args...)
	cmd.Stdin = strings.NewReader(fmt.Sprintf(script, nonce))
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb

	start := time.Now()
	runErr := cmd.Run()
	elapsed := time.Since(start)

	c, parseErr := Parse(out.Bytes(), nonce)
	if c != nil {
		c.Target, c.Elapsed = t, elapsed
	}

	// A non-zero exit with a usable collection is normal: the remote shell
	// reports the last emit's status. Only fail when nothing came back.
	if parseErr != nil || c == nil || len(c.Files) == 0 {
		if runErr != nil {
			return nil, fmt.Errorf("ssh %s: %w%s", t, runErr, stderrHint(errb.String()))
		}
		if parseErr != nil {
			return nil, fmt.Errorf("ssh %s: %w", t, parseErr)
		}
		return nil, fmt.Errorf("ssh %s: connected but returned nothing readable%s", t, stderrHint(errb.String()))
	}
	return c, nil
}
