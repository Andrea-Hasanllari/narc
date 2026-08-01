#!/usr/bin/env python3
"""A stand-in PLC that speaks just enough Modbus/TCP, EtherNet/IP and OPC UA to
exercise `narc ot` end to end.

    docs/demo/fakeplc.py                 # healthy: identifies itself
    docs/demo/fakeplc.py --exception 0x0B   # answers, reports a fault
    docs/demo/fakeplc.py --mute          # accepts the connection, says nothing
    docs/demo/fakeplc.py --wrong         # answers with something that isn't the protocol

It listens on the REAL ports (502, 44818, 4840), because narc deliberately only
speaks protocols on the ports they belong to — there is no way to tell it "talk
Modbus to port 15020", and that strictness is part of the safety story.

Port 502 is privileged. Run the whole thing inside a network namespace, which
also keeps it off any real network:

    unshare -Urn bash -c '
      sysctl -qw net.ipv4.ip_unprivileged_port_start=1
      ip link set lo up
      docs/demo/fakeplc.py --seconds 20 &
      sleep 1
      ./narc ot 127.0.0.1 --yes'


WHAT THIS PROVES AND WHAT IT DOESN'T. It proves narc builds a well-formed
read-only request, parses a well-formed reply, decodes exception codes, and
degrades honestly when the far end is mute or speaking something else. It does
NOT prove that a real PLC tolerates the request or answers the same way — narc
has never been run against real industrial equipment, and HANDOFF.md says so.
Do not let that claim drift upward on the strength of this script.
"""
import argparse
import socket
import struct
import threading


def modbus_reply(req, exception):
    # Request: MBAP(7) + [0x2B 0x0E code objid]
    if len(req) < 8:
        return None
    txn = struct.unpack(">H", req[0:2])[0]
    unit = req[6]
    fn = req[7]

    if exception is not None:
        pdu = bytes([fn | 0x80, exception])
    elif fn == 0x2B:
        objs = [(0x00, b"narc-demo"), (0x01, b"FakePLC-1000"), (0x02, b"v0.0-demo")]
        body = bytes([0x0E, 0x01, 0x01, 0x00, 0x00, len(objs)])
        for oid, val in objs:
            body += bytes([oid, len(val)]) + val
        pdu = bytes([0x2B]) + body
    else:
        pdu = bytes([fn | 0x80, 0x01])  # illegal function

    return struct.pack(">HHHB", txn, 0, len(pdu) + 1, unit) + pdu


def enip_reply(req):
    if len(req) < 24:
        return None
    # ListIdentity reply: header(24) + item count + identity item.
    name = b"FakePLC EtherNet/IP"
    item = b"\x00" * 38 + bytes([len(name)]) + name
    data = struct.pack("<H", 1) + struct.pack("<HH", 0x000C, len(item)) + item
    hdr = struct.pack("<HHIIQI", 0x0063, len(data), 0, 0, 0, 0)
    return hdr + data


def opcua_reply(req):
    if len(req) < 8 or req[0:3] != b"HEL":
        return None
    body = struct.pack("<IIIII", 0, 65535, 65535, 0, 0)
    return b"ACKF" + struct.pack("<I", 8 + len(body)) + body


def serve(port, kind, args):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)
    print(f"  {kind} on 127.0.0.1:{port}", flush=True)
    while True:
        c, _ = s.accept()
        try:
            c.settimeout(2)
            req = c.recv(1024)
            if args.mute:
                continue                      # accept, say nothing, close
            if args.wrong:
                c.sendall(b"HTTP/1.1 200 OK\r\n\r\nnot a plc\n")
                continue
            if kind == "modbus":
                rep = modbus_reply(req, args.exception)
            elif kind == "enip":
                rep = enip_reply(req)
            else:
                rep = opcua_reply(req)
            if rep:
                c.sendall(rep)
        except Exception:
            pass
        finally:
            c.close()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--modbus", type=int, default=502)
    p.add_argument("--opcua", type=int, default=4840)
    p.add_argument("--enip", type=int, default=44818)
    p.add_argument("--exception", type=lambda x: int(x, 0), default=None,
                   help="answer Modbus with this exception code, e.g. 0x0B")
    p.add_argument("--mute", action="store_true")
    p.add_argument("--wrong", action="store_true")
    p.add_argument("--seconds", type=int, default=30)
    args = p.parse_args()

    print("fake PLC listening:", flush=True)
    for port, kind in ((args.modbus, "modbus"), (args.enip, "enip"), (args.opcua, "opcua")):
        threading.Thread(target=serve, args=(port, kind, args), daemon=True).start()

    import time
    time.sleep(args.seconds)


if __name__ == "__main__":
    main()
