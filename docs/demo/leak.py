#!/usr/bin/env python3
"""Create a genuine CLOSE_WAIT pileup, the way a real socket leak looks.

The server side of a connection enters CLOSE_WAIT when the peer sends FIN and
the application never calls close(). Holding those accepted sockets reproduces
exactly what a leaking app does, so `narc doctor` can be tested against the real
kernel state rather than a mock.
"""
import socket, sys, time

count = int(sys.argv[1]) if len(sys.argv) > 1 else 15
hold = float(sys.argv[2]) if len(sys.argv) > 2 else 25

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(128)
port = srv.getsockname()[1]

accepted = []
for _ in range(count):
    client = socket.create_connection(("127.0.0.1", port))
    conn, _ = srv.accept()
    accepted.append(conn)   # never closed -> CLOSE_WAIT after the client's FIN
    client.close()

print(f"leaking {len(accepted)} sockets on port {port} for {hold}s", flush=True)
time.sleep(hold)
