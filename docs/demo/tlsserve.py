#!/usr/bin/env python3
"""Serve TLS on a port with a given certificate, so narc has a real handshake
to inspect.

Used by lab.sh to stage three certificates — already expired, expiring soon, and
healthy — because narc's TLS layer has to tell them apart and "expired" is the
case that is awkward to come by honestly. Nothing here validates anything; the
point is only that a real certificate is presented on a real connection.

    ./tlsserve.py 9443 expired.crt expired.key
"""
import http.server
import ssl
import sys
import threading

port = int(sys.argv[1])
certfile, keyfile = sys.argv[2], sys.argv[3]


class Quiet(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def do_GET(self):
        body = b"narc lab\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
# An expired certificate is the whole point of one of these servers, so the
# server must not be the thing that refuses to use it.
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.load_cert_chain(certfile, keyfile)

srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Quiet)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print(f"tls on 127.0.0.1:{port} using {certfile}", flush=True)
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    threading.Event().wait()
except KeyboardInterrupt:
    pass
