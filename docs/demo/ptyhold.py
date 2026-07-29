#!/usr/bin/env python3
"""Run a command under a pty for HOLD seconds, draining its output.

narc's --watch panels are Bubble Tea programs: without a controlling terminal
they exit immediately, so they can't be inspected by backgrounding them with
stdout redirected. This gives them a real pty and holds them open long enough
to observe the connection they make.
"""
import fcntl, os, pty, select, signal, struct, sys, termios, time

hold = float(os.environ.get("HOLD", "8"))
pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[1], sys.argv[1:])

# Give the child a sane window size or the TUI may not lay out at all.
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 140, 0, 0))

deadline = time.time() + hold
out = bytearray()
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

try:
    os.kill(pid, signal.SIGTERM)
    os.waitpid(pid, 0)
except (ProcessLookupError, ChildProcessError):
    pass

sys.stdout.write(out.decode("utf-8", "replace"))
