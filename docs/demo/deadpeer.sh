#!/usr/bin/env bash
# Stage a genuinely half-open TCP connection for `narc conns`, unprivileged.
#
#   docs/demo/deadpeer.sh dead    # peer vanishes with data in flight
#   docs/demo/deadpeer.sh idle    # long-idle connection — must NOT be flagged
#
# THE FAULT THIS STAGES, AND WHY IT MATTERS. A peer that disappears — machine
# powered off, firewall state dropped, NAT entry expired — leaves this side
# ESTABLISHED forever. `ss` shows it healthy. The application shows it healthy.
# It holds a connection-pool slot until the kernel gives up, which can be
# fifteen minutes or never. The kernel *knows*: it has been retransmitting the
# same segment with exponential backoff and getting nothing back. narc reads
# that out of tcp_info, which is the whole reason it asks for INET_DIAG_INFO.
#
# TWO TRAPS THAT MADE EARLIER VERSIONS OF THIS SCRIPT PROVE NOTHING:
#
#   1. Both endpoints in ONE namespace. Traffic between two local addresses
#      never touches the wire — the kernel short-circuits it — so `tc netem` on
#      the veth never sees a packet and the connection stays perfectly healthy.
#      The client and server must be in SEPARATE network namespaces.
#   2. Downing the peer interface instead of dropping packets. A veth pair
#      shares carrier, so downing one end drops carrier on the other and the
#      local kernel then refuses to send at all. Nothing is ever retransmitted,
#      so there is no tcp_info evidence to find. `tc netem loss 100%` is the
#      right tool: the link stays up and packets vanish silently, exactly like a
#      peer that stopped existing.
#
# Also: the receiving app must keep reading. If it doesn't, the receive window
# closes and the connection goes into zero-window persist instead — a real but
# *different* fault, where data sits unsent rather than unacked.
set -euo pipefail

NARC="${NARC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/narc}"
[[ -x "$NARC" ]] || { echo "no narc binary at $NARC — run ./build.sh first" >&2; exit 1; }

scenario="${1:-help}"
WAIT="${WAIT:-25}"

if [[ "$scenario" != "dead" && "$scenario" != "idle" ]]; then
  sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \?//'
  exit 2
fi

inner=$(mktemp); trap 'rm -f "$inner"' EXIT
cat > "$inner" <<'INNER'
set -e
SCENARIO="$NARC_SCENARIO"; WAIT="$NARC_WAIT"; NARC="$NARC_BIN"

spawn_ns() {   # -> pid of a process holding a fresh netns
  # stdout must be redirected, or $(...) capturing this blocks until the child
  # exits: it inherits the pipe.
  unshare -n sleep 600 >/dev/null 2>&1 &
  local pid=$!
  for _ in $(seq 1 50); do [ -e "/proc/$pid/ns/net" ] && break; sleep 0.1; done
  echo "$pid"
}

far=$(spawn_ns)

# The client stays here; the server lives in its own namespace, so traffic
# genuinely crosses the veth and netem can act on it.
ip link add cli type veth peer name srv
ip link set srv netns "$far"
ip addr add 10.99.0.1/24 dev cli
ip link set cli up
ip link set lo up
nsenter -t "$far" -n ip addr add 10.99.0.2/24 dev srv
nsenter -t "$far" -n ip link set srv up
nsenter -t "$far" -n ip link set lo up

# A server that keeps reading, so bytes are genuinely in flight rather than
# piling up against a closed receive window.
nsenter -t "$far" -n python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.99.0.2", 9099)); s.listen(1)
c, _ = s.accept()
while True:
    if not c.recv(1 << 16):
        break
' >/dev/null 2>&1 &
sleep 1

if [ "$SCENARIO" = idle ]; then
  # Connect and then say nothing at all. Nothing in flight, ever.
  python3 -c '
import socket, time
c = socket.socket(); c.connect(("10.99.0.2", 9099)); time.sleep(300)
' >/dev/null 2>&1 &
  sleep "$WAIT"
else
  # Connect and keep sending, then make the peer vanish.
  python3 -c '
import socket, threading, time
c = socket.socket(); c.connect(("10.99.0.2", 9099))
def snd():
    try:
        while True:
            c.send(b"x" * 4096); time.sleep(0.01)
    except OSError:
        pass
threading.Thread(target=snd, daemon=True).start()
time.sleep(300)
' >/dev/null 2>&1 &
  sleep 2
  tc qdisc add dev cli root netem loss 100%
  sleep "$WAIT"
fi

echo "--- tcp_info as the kernel reports it:"
"$NARC" conns --json 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
for s in d.get("sockets", []):
    if s["state"] != "ESTABLISHED" or s.get("local_port") == 9099:
        continue
    i = s.get("tcp_info") or {}
    print("   %s:%s -> %s:%s  txq=%s flags=%s" % (
        s["local_addr"], s["local_port"], s.get("remote_addr"), s.get("remote_port"),
        s.get("tx_queue"), s.get("flags")))
    print("     unacked=%s retransmits=%s backoff=%s ca_state=%s last_ack=%sms total_retrans=%s" % (
        i.get("unacked"), i.get("retransmits"), i.get("backoff"),
        i.get("ca_state"), i.get("last_ack_recv_ms"), i.get("total_retrans")))
for f in d.get("flags", []):
    print("   REPORT FLAG:", f)
'
"$NARC" conns >/dev/null 2>&1; echo "   narc conns exit=$?"
INNER

echo "== $scenario: waiting ${WAIT}s"
NARC_SCENARIO="$scenario" NARC_WAIT="$WAIT" NARC_BIN="$NARC" \
  unshare -Urn --map-root-user bash "$inner"
