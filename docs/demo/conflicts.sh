#!/usr/bin/env bash
# Stage address conflicts for `narc conflicts`, unprivileged.
#
#   docs/demo/conflicts.sh clean      # nothing wrong — narc must find nothing
#   docs/demo/conflicts.sh duplicate  # two devices claiming one address
#   docs/demo/conflicts.sh vrrp       # a failover, which must NOT be an alarm
#   docs/demo/conflicts.sh netmask    # a device from another network on this wire
#   docs/demo/conflicts.sh stolen     # something answering for OUR address
#
# HOW HONEST IS THIS? Read before trusting the output.
#
# The kernel ARP cache narc reads is completely real: these scenarios drive it
# with `ip neigh replace`, and narc's read path, sampling and judgement are
# exercised end to end against a live kernel. What is *simulated* is the cause —
# there are not two actual machines fighting over an address, because staging
# that needs two hosts on one bridged segment and rootless namespaces make it
# more trouble than it proves.
#
# So: this proves narc reports a conflicting ARP cache correctly. It does not
# prove the kernel populates the cache that way when two real devices collide.
# That claim needs hardware, and HANDOFF.md §6 says narc has not been run
# against it.
#
# Same sysfs/netns trap as nicfault.sh: a mount namespace is required, because
# `unshare -Urn` alone leaves you looking at the host's /proc.
set -euo pipefail

NARC="${NARC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/narc}"
[[ -x "$NARC" ]] || { echo "no narc binary at $NARC — run ./build.sh first" >&2; exit 1; }

scenario="${1:-help}"

# stage runs $1 inside a namespace with a veth pair up and addressed.
stage() {
  unshare -Urnm bash -c "
    set -e
    # /proc/net follows the task's network namespace directly, so unlike
    # /sys/class/net it needs no remount — see nicfault.sh for that trap.
    ip link add veth0 type veth peer name veth1
    ip addr add 10.9.9.1/24 dev veth0
    ip addr add 10.9.9.2/24 dev veth1
    ip link set veth0 up
    ip link set veth1 up
    ip link set lo up
    # A default route is what makes narc treat veth0 as this hosts own wire; the
    # netmask-disagreement and stolen-address checks are relative to it. Without
    # a route narc reports those two as not checked rather than guessing.
    # (No apostrophes or double quotes in here: this whole block is inside a
    # double-quoted bash -c string, and either one ends it early.)
    ip route add default via 10.9.9.2 dev veth0
    sleep 0.3
    $1
  "
}

case "$scenario" in
clean)
  echo "== a quiet segment: narc must find nothing, exit 0"
  stage "ip neigh replace 10.9.9.50 lladdr 52:54:00:aa:00:01 dev veth0 nud reachable
         '$NARC' conflicts --interval 1s --samples 2; echo \"exit=\$?\""
  ;;

duplicate)
  echo "== two devices claiming 10.9.9.50: CRITICAL, exit 2"
  # Both answer every ARP request, so the cache flips between them within
  # seconds. That speed is exactly what separates this from a DHCP lease moving.
  stage "ip neigh replace 10.9.9.50 lladdr 52:54:00:aa:00:01 dev veth0 nud reachable
         ( sleep 0.6; ip neigh replace 10.9.9.50 lladdr 52:54:00:bb:00:02 dev veth0 nud reachable
           sleep 0.6; ip neigh replace 10.9.9.50 lladdr 52:54:00:aa:00:01 dev veth0 nud reachable ) &
         '$NARC' conflicts --interval 2s --samples 6; echo \"exit=\$?\"
         wait"
  ;;

vrrp)
  echo "== a VRRP failover: must be reported as a failover, NOT a duplicate, exit 0"
  # 00:00:5e:00:01:xx is the reserved IPv4 virtual-router range. narc has to
  # recognise it, or every redundant gateway in the estate raises a false alarm.
  stage "ip neigh replace 10.9.9.254 lladdr 00:00:5e:00:01:01 dev veth0 nud reachable
         ( sleep 0.6; ip neigh replace 10.9.9.254 lladdr 00:00:5e:00:01:02 dev veth0 nud reachable ) &
         '$NARC' conflicts --interval 2s --samples 6; echo \"exit=\$?\"
         wait"
  ;;

netmask)
  echo "== a device from 192.168.7.0/24 answering on a 10.9.9.0/24 wire: WARNING, exit 1"
  stage "ip neigh replace 192.168.7.20 lladdr 52:54:00:cc:00:03 dev veth0 nud reachable
         '$NARC' conflicts --interval 1s --samples 2; echo \"exit=\$?\""
  ;;

stolen)
  echo "== something answering for THIS host's own address: CRITICAL, exit 2"
  # 10.9.9.1 belongs to veth0. An ARP entry for it means somebody else replied.
  stage "ip neigh replace 10.9.9.1 lladdr 52:54:00:dd:00:04 dev veth1 nud reachable
         '$NARC' conflicts --interval 1s --samples 2; echo \"exit=\$?\""
  ;;

*)
  sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \?//'
  exit 2
  ;;
esac
