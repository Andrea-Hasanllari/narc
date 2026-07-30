#!/usr/bin/env python3
"""Create a genuine CLOSE_WAIT pileup *toward a peer*, the way a leaking client
looks from the machine running narc.

This is the mirror of leak.py. That one leaks on the server side, which is what
`narc doctor` and `narc conns` report. This one leaks on the *client* side, so
the stuck sockets have the peer as their remote address — which is what
`narc why <host:port>` correlates on, and the failure its SELF row exists for:
the far end is perfectly healthy and this host is still broken against it.

The server here accepts and immediately closes, sending FIN. Each client then
sits in CLOSE_WAIT because it never calls close() — exactly what a connection
pool with a leak does.

    ./leakto.py 30 25          # 30 stuck sockets, held for 25s
    narc why 127.0.0.1:<port>  # the port it prints
"""
import socket, sys, threading, time

count = int(sys.argv[1]) if len(sys.argv) > 1 else 30
hold = float(sys.argv[2]) if len(sys.argv) > 2 else 25

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(128)
port = srv.getsockname()[1]


def serve():
    """Accept and immediately close, so the client's socket enters CLOSE_WAIT."""
    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        conn.close()


threading.Thread(target=serve, daemon=True).start()

leaked = []
for _ in range(count):
    c = socket.create_connection(("127.0.0.1", port))
    leaked.append(c)  # never closed, and the peer already sent FIN

# Give the kernel a moment to move them all into CLOSE_WAIT before announcing.
time.sleep(0.3)
print(f"leaking {len(leaked)} client sockets toward 127.0.0.1:{port} for {hold}s", flush=True)
time.sleep(hold)
