// Package remote collects another Linux host's diagnostic surface over SSH,
// without installing anything on it.
//
// # Why it shells out to ssh
//
// narc's standing principle is to build the depth and wrap only what is
// genuinely commodity. SSH client behaviour is the clearest example of
// commodity there is: `~/.ssh/config`, `ProxyJump` through a bastion, agent
// forwarding, `known_hosts` prompts, certificates, kerberos, and whatever the
// site's security team already mandated. An operator has all of that configured
// already, and a Go SSH client would either reimplement it badly or ignore it.
// So narc runs the system `ssh`, and every alias and jump host the operator
// already relies on keeps working.
//
// # Why one round trip
//
// The naive shape is one `ssh host cat <file>` per file, which for a full
// posture is well over a hundred connections. narc sends **one** command that
// walks the files it needs and streams them back framed. A remote collection is
// one connection, one authentication, one round trip.
//
// # What "agentless" actually means here
//
// Nothing is copied to the target and nothing is installed. The remote side
// runs `sh` with `cat`, `ls` and `printf` — no narc binary, no Python, no
// package. Everything narc reads is a world-readable file under /proc, /sys or
// /etc, so it works as an unprivileged user; what that costs is stated in the
// collection itself rather than silently missing.
package remote

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io/fs"
	"strings"
	"time"
)

// Target is a host to collect from, in the form the system ssh understands:
// "host", "user@host", or an alias out of ~/.ssh/config.
type Target string

// Host returns the part after any user@, for display.
func (t Target) Host() string {
	s := string(t)
	if i := strings.LastIndex(s, "@"); i >= 0 {
		return s[i+1:]
	}
	return s
}

// Check refuses what ssh would not read as a host. "-oProxyCommand=…" runs a
// command on this machine, and a list of hosts can come from anywhere (F103).
func (t Target) Check() error {
	if t == "" || strings.HasPrefix(string(t), "-") {
		return fmt.Errorf("%q is not a host: want user@host, or a name from ~/.ssh/config", string(t))
	}
	return nil
}

// Options tunes a remote collection.
type Options struct {
	// Timeout bounds the whole exchange.
	Timeout time.Duration
	// SSHArgs are extra arguments passed through to ssh, for the cases narc
	// shouldn't try to model: -J bastion, -i key, -p port, -o StrictHostKeyChecking=…
	SSHArgs []string
	// Command overrides the ssh binary. Present so the transport can be tested
	// against a local stub without an SSH server.
	Command string
}

func DefaultOptions() Options {
	return Options{Timeout: 30 * time.Second, Command: "ssh"}
}

// Collection is what one remote host handed back.
type Collection struct {
	Target   Target
	Hostname string
	// Files is every file the remote side could read, keyed by absolute path.
	Files map[string][]byte
	// Unreadable lists paths that exist but the remote user could not read.
	// This is the difference between "the host has no such thing" and "narc was
	// not allowed to look", and it is exactly the ambiguity the bundle work
	// exists to remove.
	Unreadable []string
	Elapsed    time.Duration
}

func stderrHint(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return " — " + s
}

func newNonce() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating a framing nonce: %w", err)
	}
	return "narc" + hex.EncodeToString(b), nil
}

// Parse decodes the framed stream. It is separated from the transport so the
// wire format can be tested and fuzzed against constructed bytes, the same
// treatment the mDNS, banner, /proc and netlink parsers got.
//
// Every frame is treated as untrusted. The remote host is, after all, the thing
// being diagnosed — it may be misbehaving, and a hostile one is not a stretch.
func Parse(b []byte, nonce string) (*Collection, error) {
	c := &Collection{Files: map[string][]byte{}}
	hdr := []byte(nonce)

	lines := bytes.Split(b, []byte("\n"))
	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		if !bytes.HasPrefix(ln, hdr) {
			continue // preamble, motd, or stray output: ignore
		}
		rest := ln[len(hdr):]
		if len(rest) == 0 {
			continue
		}
		kind, arg := rest[0], strings.TrimSpace(string(rest[1:]))

		switch kind {
		case 'H':
			c.Hostname = sanitiseLine(arg)
		case 'X':
			c.Unreadable = append(c.Unreadable, arg)
		case 'D':
			return c, nil // done marker: a complete collection
		case 'F':
			path := arg
			var body [][]byte
			end := false
			for i++; i < len(lines); i++ {
				if bytes.HasPrefix(lines[i], hdr) && len(lines[i]) > len(hdr) && lines[i][len(hdr)] == 'E' {
					end = true
					break
				}
				body = append(body, lines[i])
			}
			if !end {
				// Truncated mid-file: the connection dropped or the remote
				// shell died. Keep what arrived but do not pretend it is whole.
				return c, fmt.Errorf("remote stream ended inside %s", path)
			}
			if path != "" {
				c.Files[path] = bytes.Join(body, []byte("\n"))
			}
		}
	}
	// No done marker: the stream was cut short.
	return c, fmt.Errorf("remote stream ended without a completion marker")
}

// sanitiseLine strips control characters from remote-supplied text. A hostname
// is attacker-influenced data in the same way a service banner is — finding ㉑
// was escape-sequence injection from a banner into narc's own output.
func sanitiseLine(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		out = append(out, r)
		if len(out) >= 128 {
			break
		}
	}
	return string(out)
}

// FS presents a Collection as a read-only filesystem, so collectors written
// against fs.FS read a remote host with no further change. Paths are absolute
// on the wire and rooted here, matching os.DirFS("/").
func (c *Collection) FS() fs.FS { return mapFS(c.Files) }

// File returns one collected file.
func (c *Collection) File(path string) ([]byte, bool) {
	b, ok := c.Files[path]
	return b, ok
}
