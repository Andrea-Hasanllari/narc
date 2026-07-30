#!/usr/bin/env python3
"""Run a command under a pty for HOLD seconds, draining its output.

narc's --watch panels are Bubble Tea programs: without a controlling terminal
they exit immediately, so they can't be inspected by backgrounding them with
stdout redirected. This gives them a real pty and holds them open long enough
to observe the connection they make.

A bare pty is not a terminal emulator, and Bubble Tea opens by *asking* the
terminal questions: OSC 11 for the background colour, CSI 6n for the cursor
position. Nothing answers here, so it blocks for a full five seconds before it
paints anything — long enough to look exactly like narc hanging on a timeout,
which cost an investigation. So answer the queries. First frame: 5.02s → 0.02s.
"""
import fcntl, os, pty, select, signal, struct, sys, termios, time

hold = float(os.environ.get("HOLD", "8"))
pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[1], sys.argv[1:])

# Give the child a sane window size or the TUI may not lay out at all.
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 140, 0, 0))

# What a real emulator would reply with: a dark background, cursor at 1;1.
REPLIES = ((b"\x1b]11;?", b"\x1b]11;rgb:1e1e/1e1e/1e1e\x1b\\"), (b"\x1b[6n", b"\x1b[1;1R"))

deadline = time.time() + hold
out = bytearray()
answered = set()
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.2)
    if r:
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
        for query, reply in REPLIES:
            if query not in answered and query in chunk:
                answered.add(query)
                os.write(fd, reply)

try:
    os.kill(pid, signal.SIGTERM)
    os.waitpid(pid, 0)
except (ProcessLookupError, ChildProcessError):
    pass

sys.stdout.write(out.decode("utf-8", "replace"))
