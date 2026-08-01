#!/usr/bin/env python3
"""Stage fd / socket pressure so narc's two expensive walks can be measured.

Finding ⑮ is about `attributeProcesses` walking every fd on the box, and the
netlink work is about the size of the socket table. Both were argued about for
a long time without a number attached, because a desktop has neither problem.
This produces them on demand, unprivileged.

    fdhog.py fds 200000        # 200k open fds → times the /proc/<pid>/fd walk
    fdhog.py sockets 20000     # 20k bound listeners → times the table read

Then, in another shell:

    /usr/bin/time -f '%e s (%U user %S sys)' ./narc conns --listen --udp --json >/dev/null

Measured on a 32 GB laptop, 2026-08-01: the fd walk is linear at ~3.7 us/fd
(2,668 fds -> 0.01 s; 202,674 -> 0.74 s), and the table read is ~2x faster on
netlink than on /proc above a few thousand sockets.

Two things that cost time to rediscover:

  - Unbound sockets never reach the kernel's hash tables, so `socket()` alone
    adds nothing to /proc/net/tcp or to a sock_diag dump. They must be bound and
    listening to count. That is why `sockets` mode binds.
  - `ulimit -n` is the ceiling; on Fedora it is 524288, so 200k is fine. If the
    process dies early it hit the limit, and the count it reached is printed.

Ctrl-C or SIGTERM to release everything.
"""
import os
import signal
import socket
import sys


def hold_fds(n):
    held = []
    for _ in range(n):
        try:
            held.append(os.open("/dev/null", os.O_RDONLY))
        except OSError as e:
            print(f"stopped at {len(held)}: {e}", flush=True)
            break
    return held


def hold_sockets(n):
    held = []
    for _ in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
        except OSError as e:
            print(f"stopped at {len(held)}: {e}", flush=True)
            break
        held.append(s)
    return held


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("fds", "sockets"):
        print(__doc__)
        return 2
    mode, n = sys.argv[1], int(sys.argv[2])

    held = hold_fds(n) if mode == "fds" else hold_sockets(n)
    total = len(os.listdir(f"/proc/{os.getpid()}/fd"))
    print(f"pid={os.getpid()} {mode}={len(held)} fds_in_proc={total}", flush=True)
    print("holding — Ctrl-C to release", flush=True)

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        signal.pause()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
