#!/usr/bin/env bash
# Stage a real PMTU blackhole and run a command inside it — no root required.
#
# A blackhole is a link that silently drops packets above some size *and* whose
# ICMP "fragmentation needed" never reaches the sender. The connection then opens
# normally and hangs the moment a full-size segment is needed, while every other
# layer reports perfect health. It is the failure `narc path` exists for, and the
# one `narc why` would otherwise read as a filtered port.
#
# The topology matters, and getting it wrong produces a test that passes for the
# wrong reason. A two-namespace veth pair with mismatched MTUs looks right but
# isn't: the sender's kernel knows its peer's MTU and refuses the send locally
# with ENOBUFS, so nothing ever reaches the network and the "blackhole" is a
# purely local fact. A genuine blackhole is *remote* — the sending host has no
# idea, its packets leave happily, and they die out of sight.
#
# So: three namespaces, with the constriction one hop away.
#
#   A (10.99.0.1) ──1500── R ──1500── B (10.99.1.2, receives on a 1280 link)
#
# A's link is 1500, so A sends full-size packets without complaint. R forwards
# them. B's interface is 1280, so the kernel drops anything larger *on receive* —
# and a receive-side drop generates no ICMP at all, which is exactly the silence
# that defines a blackhole. Nothing anywhere tells A.
#
# `unshare -Urn` gives us a user namespace owning a fresh network namespace, so
# the veths, the MTUs, forwarding and even the ping_group_range sysctl are all
# configurable without touching the real host and without sudo.
#
#   docs/demo/mtuhole.sh ./narc path 10.99.1.2
#   docs/demo/mtuhole.sh ./narc why 10.99.1.2:8080
#   docs/demo/mtuhole.sh ping -c1 -M do -s 1400 10.99.1.2     # the raw symptom
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: $0 <command...>   (e.g. $0 ./narc path 10.99.1.2)" >&2; exit 2; }

cmd=$(command -v "$1" 2>/dev/null || readlink -f "$1"); shift

inner=$(mktemp); trap 'rm -f "$inner"' EXIT
cat > "$inner" <<'INNER'
set -euo pipefail

# The unprivileged ICMP socket is gated per network namespace. The range must
# stay inside the gids actually mapped into the user namespace — only gid 0 is,
# and in here we *are* gid 0, so "0 0" is both the widest accepted value and
# enough. "0 2147483647" fails with EINVAL.
open_ping() { echo "0 0" > /proc/sys/net/ipv4/ping_group_range; }
open_ping

spawn_ns() {           # -> pid of a process holding a fresh netns
  # Redirect the child's stdout, or the command substitution capturing this
  # function's output blocks until `sleep` exits: it inherits the pipe.
  unshare -n sleep 600 >/dev/null 2>&1 &
  local pid=$!
  for _ in $(seq 1 50); do [ -e "/proc/$pid/ns/net" ] && break; sleep 0.1; done
  echo "$pid"
}
router=$(spawn_ns)
far=$(spawn_ns)

# A ── R
ip link add a2r type veth peer name r2a
ip link set r2a netns "$router"
ip addr add 10.99.0.1/24 dev a2r
ip link set a2r mtu 1500 up
ip link set lo up

nsenter -t "$router" -n ip addr add 10.99.0.2/24 dev r2a
nsenter -t "$router" -n ip link set r2a mtu 1500 up
nsenter -t "$router" -n ip link set lo up

# R ── B, with B's side narrow. Both of R's links stay at 1500 so that R has no
# reason to emit a "fragmentation needed": from R's point of view the packet
# fits the link it is sending on. The drop happens inside B, on receive.
nsenter -t "$router" -n ip link add r2b type veth peer name b2r
nsenter -t "$router" -n ip link set b2r netns "$far"
nsenter -t "$router" -n ip addr add 10.99.1.1/24 dev r2b
nsenter -t "$router" -n ip link set r2b mtu 1500 up
nsenter -t "$router" -n sysctl -qw net.ipv4.ip_forward=1

nsenter -t "$far" -n ip addr add 10.99.1.2/24 dev b2r
nsenter -t "$far" -n ip link set b2r mtu 1280 up
nsenter -t "$far" -n ip link set lo up
nsenter -t "$far" -n sh -c 'echo "0 0" > /proc/sys/net/ipv4/ping_group_range'

# A reaches B through R.
ip route add 10.99.1.0/24 via 10.99.0.2
nsenter -t "$far" -n ip route add 10.99.0.0/24 via 10.99.1.1

# Something for the far end to accept connections on, so the blackhole can be
# demonstrated where it actually bites: a port that opens fine and then hangs.
nsenter -t "$far" -n python3 -m http.server 8080 --bind 10.99.1.2 >/dev/null 2>&1 &
listener=$!
sleep 0.4

echo "staged: 10.99.0.1 ──1500── 10.99.0.2 [router] 10.99.1.1 ──1500── 10.99.1.2 (receives on 1280)"
echo "        the sender's kernel sees only 1500 links; packets die out of sight, with no ICMP"
echo "        10.99.1.2:8080 is listening — the port opens, then large responses vanish"
echo

set +e
"$NARC_CMD" ${NARC_ARGS:+$NARC_ARGS}
rc=$?
kill "$router" "$far" "$listener" 2>/dev/null
exit $rc
INNER

NARC_CMD="$cmd" NARC_ARGS="$*" unshare -Urn --map-root-user bash "$inner"
