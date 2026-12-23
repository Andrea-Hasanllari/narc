#!/usr/bin/env bash
# Stage real physical-layer faults for `narc nic`, unprivileged.
#
# Everything here runs inside a user+network+mount namespace, so it needs no
# root and touches nothing on the host. veth pairs give a live kernel with real
# carrier transitions and real counters.
#
#   docs/demo/nicfault.sh healthy   # a clean pair — narc must find nothing
#   docs/demo/nicfault.sh flap      # link flapping during the sample window
#   docs/demo/nicfault.sh lost      # a link that carried traffic and then died
#   docs/demo/nicfault.sh unused    # an up port that was never connected
#   docs/demo/nicfault.sh doctor    # the same fault seen from doctor's front page
#
# WHAT THIS CANNOT STAGE, and why it doesn't try: CRC errors, frame-alignment
# errors and late collisions require damaged electrical signalling on a physical
# wire. No amount of veth will produce them, because there is no wire. Those
# paths are covered instead by internal/nic/read_linux_test.go, which builds a
# sysfs-shaped tree and drives the *real* reader over it. Don't "fix" this
# script by faking those counters — it would prove nothing that the test doesn't
# already prove, and it would prove it less honestly.
#
# THE TRAP WORTH NOT REDISCOVERING: `unshare -Urn` alone gives you a new network
# namespace whose interfaces are invisible in /sys/class/net, because sysfs is
# still the host's. You get a new netns and the old sysfs view, so narc reports
# the host's NICs and every staged fault silently does nothing. A mount
# namespace (-m) plus `mount -t sysfs none /sys` is required, not optional.
set -euo pipefail

NARC="${NARC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/narc}"
[[ -x "$NARC" ]] || { echo "no narc binary at $NARC — run ./build.sh first" >&2; exit 1; }

scenario="${1:-help}"

stage() {
  # $1 = shell to run once the namespace and veths exist.
  unshare -Urnm bash -c "
    set -e
    mount -t sysfs none /sys
    ip link add veth0 type veth peer name veth1
    ip addr add 10.9.9.1/24 dev veth0
    ip addr add 10.9.9.2/24 dev veth1
    ip link set veth0 up
    ip link set veth1 up
    sleep 0.3
    $1
  "
}

case "$scenario" in
healthy)
  echo "== a healthy pair: narc must report nothing and exit 0"
  stage "'$NARC' nic --interval 1s; echo \"exit=\$?\""
  ;;

flap)
  echo "== link flapping while narc watches: WARNING, exit 1 (on real hardware it is CRITICAL)"
  # The flap has to land *inside* the sampling window, which is why narc gets a
  # 3s interval and the toggle happens a second in.
  stage "( sleep 1; ip link set veth1 down; sleep 0.3; ip link set veth1 up ) &
         '$NARC' nic --interval 3s; echo \"exit=\$?\"
         wait"
  ;;

lost)
  echo "== the default route's link carried traffic and then went down: CRITICAL, exit 2"
  # The ping matters: the finding turns on whether the interface has ever
  # carried a frame, which is what separates a dead link from an unused port.
  stage "ip route add default via 10.9.9.2 dev veth0
         ping -c 3 -W 1 10.9.9.2 >/dev/null 2>&1 || true
         ip link set veth1 down
         sleep 0.3
         '$NARC' nic --interval 1s; echo \"exit=\$?\""
  ;;

unused)
  echo "== an up port that was never connected: INFO only, exit 0"
  stage "ip link add veth2 type veth peer name veth3
         ip link set veth2 up
         '$NARC' nic --interval 1s; echo \"exit=\$?\""
  ;;

doctor)
  echo "== the same flap, seen from doctor's front page"
  stage "ping -c 2 -W 1 10.9.9.2 >/dev/null 2>&1 || true
         ( sleep 0.4; ip link set veth1 down; sleep 0.2; ip link set veth1 up ) &
         '$NARC' doctor; echo \"exit=\$?\"
         wait"
  ;;

*)
  sed -n '2,26p' "${BASH_SOURCE[0]}" | sed 's/^# \?//'
  exit 2
  ;;
esac
