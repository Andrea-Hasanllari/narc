# Porting narc

**narc's supported target is Linux (amd64, arm64).** That is a deliberate choice, not
a limitation waiting to be fixed — see *Why Linux only* below.

Other platforms still **compile**, and report their gaps explicitly. This file is the
complete answer to "what would a port cost?"

---

## Why Linux only

narc's value is depth of diagnosis, and the depth is all kernel surface:

| Capability | Linux mechanism | Portable equivalent |
|---|---|---|
| **physical-layer faults** | `/sys/class/net/*/statistics` (CRC, late collisions, carrier) | partial and weaker: macOS `netstat -i` and Windows `Get-NetAdapterStatistics` expose no reliable late-collision counter, which is the signal the duplex-mismatch finding rests on |
| socket → **owning process** | `/proc/net/*` inode ⋈ `/proc/<pid>/fd` | none — you'd shell out to `lsof`, and lowest-common-denominator APIs carry no PID |
| remote collection | one `ssh host sh` round trip reading /proc, /sys, /etc | the *transport* is portable; the **paths are not** — every file narc collects is a Linux kernel interface |
| socket → **owning service** | netlink `INET_DIAG_CGROUP_ID` ⋈ `/sys/fs/cgroup` | none, and nothing close — this is a cgroup-v2 concept |
| fast socket enumeration | netlink `sock_diag` | none |
| MAC per IP | `/proc/net/arp` | per-OS: `sysctl NET_RT_FLAGS` (BSD/macOS), `GetIpNetTable` (Windows) |
| remediation advice | `systemctl`, `net.ipv4.*`, `ulimit -n` | none — each OS needs its own catalog written by someone who knows it |
| half-open dead-peer detection | `tcp_info` via netlink | none |
| path walk and MTU blackholes | unprivileged ICMP/ICMPv6 ping sockets + `IP(V6)_RECVERR` error queue | none at that privilege level; elsewhere it needs raw sockets |
| Wi-Fi link quality | nl80211 over generic netlink | per-OS: CoreWLAN (macOS), `WlanQueryInterface` (Windows) |
| TCP health (listen overflows, retransmits), conntrack | `/proc/net/snmp`, `/proc/net/netstat`, `nf_conntrack_*` | per-OS counters with different names and meanings |
| clock sync state | `adjtimex` | per-OS |

The remedies are the important row. narc's differentiator is the copy-pasteable `→` fix
line, and **fix advice does not translate** — it multiplies. Three shallow remedy
catalogs are worse than one good one. A cross-platform abstraction would force every
feature down to the lowest common denominator, which is exactly the tier where narc has
nothing to say.

Note that Linux-only narc still covers most Windows/AD environments: you don't need to
*run on* Windows to *diagnose* it. `narc db mssql` works fine from Linux against a SQL
Server, and `narc subnet`'s NetBIOS resolver exists specifically to name Windows hosts.
Only `narc conns` must be local to the host it inspects.

---

## The port surface

Every OS-specific facility lives behind a build-tagged file pair. Adding a platform means
adding the matching `_<goos>.go` files below — nothing else.

```
internal/scan/neigh_linux.go       neighborTable() Neighbors() NeighborSupport()   ARP / IP→MAC
internal/scan/arponly_linux.go     confirmedNeighbors()                            ARP entries the kernel confirmed
internal/scan/{neigh,arponly,nofile}_other.go   ← stubs for !linux

internal/platform/icmp_linux.go    icmpSupport()                                    can this user open ping sockets
internal/platform/icmp_other.go    ← stub

internal/nic/read_linux.go         Collect() Run() Support()                        link state + driver counters
internal/nic/read_other.go         ← stub

internal/path/trace_linux.go       Trace() ProbeMTU() Support() systemResolvers()   hops, path MTU, resolvers
internal/path/trace_other.go       ← stub

internal/why/gap_linux.go          readArrived()                                    what TCP received, from tcp_info
internal/why/gap_other.go          ← stub: a blackhole stays one of two causes

internal/wifi/nl80211_linux.go     Read() Wireless()                                Wi-Fi station info
internal/wifi/nl80211_other.go     ← stub

internal/doctor/route_linux.go     defaultRoute() defaultRoutes4() RouteSupport()   /proc/net/route
internal/doctor/counters_linux.go  procRoot                                         /proc tables for TCP + conntrack
internal/doctor/clock_linux.go     kernelSynced()                                   adjtimex
internal/doctor/{route,counters,clock}_other.go   ← stubs

internal/remote/collect_linux.go   Collect()                                        SSH collection + remote path list
internal/remote/posture_linux.go   BuildPosture()                                   remote bytes → nic/conns/doctor types
internal/remote/collect_other.go   ← stub

internal/conns/local_linux.go      newLocal() Support()                             socket table + PID
internal/conns/netlink_linux.go    netlinkSockets()                                 socket table via sock_diag
internal/conns/cgroup_linux.go     attributeUnits()                                 socket → systemd unit
internal/conns/local_other.go      ← stub
```

`netlink_linux.go` and `cgroup_linux.go` have no `_other.go` counterpart on purpose: nothing
outside a `_linux.go` file calls them, so the `GOOS=darwin` build lint already proves the
boundary holds. Add a stub only if a cross-platform file ever needs to call them.

Find them all with:

```bash
ls internal/*/*_other.go internal/*/*_linux.go
```

Four things are OS-coupled but *not* build-tagged, and a porter must handle them:

| What | Where | Note |
|---|---|---|
| Raw-socket ICMP privilege model | `internal/scan/scan.go` (`SetPrivileged`) | root/`CAP_NET_RAW` on Linux; differs elsewhere. Reported at runtime by `platform.Capabilities()`, not at compile time. |
| Physical remedy catalog | `internal/nic/nic.go` (the `judge*` functions) | Plain strings — `ethtool -G`, "replace the patch cable", "re-route away from the VFD". Ethernet-specific as well as Linux-specific; a port needs its own, and the compiler will **not** catch this. |
| Doctor's own remedies | `internal/doctor/*.go` (`judge*`) | `sysctl`, `nmcli`, `timedatectl`, `ip link`, `wg show` — Linux strings in portable files, by design (they are text, not calls). |
| Remedy catalog | `internal/conns/conns.go` (`analyze`, `restartCommand`, `restartAdvice`) | Plain strings — `systemctl`, `net.ipv4.*`. A port needs its own catalog; the compiler will **not** catch this. `restartCommand` also encodes systemd's unit model (scopes aren't restartable, user units need `--user`), which has no equivalent elsewhere. |

---

## Rules for contributors

1. **OS-specific code goes in a build-tagged file.** Never behind a `runtime.GOOS`
   branch in otherwise-portable code.
   *One nuance worth knowing:* `internal/remote` names /proc and /sys paths that
   are **sent to a remote host**, never opened locally, so the rule's rationale
   doesn't strictly apply there. It is tagged anyway — narrowing the lint to
   allow that case would weaken it everywhere, and narc is Linux-only so the tag
   costs nothing today. If narc ever wants to run *from* macOS purely as a
   collector for Linux targets, `internal/remote` is the one package where that
   would nearly work already, and `collect_linux.go` says so.

2. **No `/proc` path outside a `*_linux.go` file** (or its `*_linux_test.go`,
   which Go constrains to Linux by the same filename rule). The gate greps for this —
   see `scripts/gate.sh`. A `/proc` read compiles fine on any OS and
   fails at runtime, so the compiler can't help; the grep can.
3. **Degrade explicitly, never silently.** Every gap must be reachable through
   `internal/platform.Capabilities()` with a `Detail` (why) and an `Impact` (what the
   user loses). In a diagnostic tool a blank column is worse than an error, because
   users draw conclusions from absence.
4. **Fail loudly when there's no useful degraded form.** `neighborTable` returns an
   empty map (a sweep without MACs is still useful). `newLocal` returns an error (a
   socket inspector with no socket table would report "no problems found", which is a
   lie).
5. `GOOS=darwin go build ./...` must stay green. It won't catch a hardcoded `/proc`
   string, but it does catch a new Linux facility added without a stub, and any
   Linux-only syscall or `x/sys/unix` constant.

---

## Checking the current host

```bash
narc caps          # table: what's available, why, what each gap costs
narc caps --json   # same, machine-readable
```

The two most common gaps have nothing to do with the OS — they're **no ICMP for your group**
(the kernel's `net.ipv4.ping_group_range`) and **nmap not installed** (service-version detection falls back to
a banner grab). Both used to degrade silently. `narc caps` is the answer to "why is this
column empty?"

---

## If you want to port anyway

Rough order of value:

1. **macOS** — field engineers and SREs carry Macs. `conns` via `libproc`
   (`proc_pidfdinfo`) or `lsof`; ARP via `sysctl(NET_RT_FLAGS)`. Needs its own remedy
   catalog (`launchctl`, `net.inet.ip.portrange.*`).
2. **Windows** — `conns` via `GetExtendedTcpTable` (iphlpapi), ARP via `GetIpNetTable`.
   Different privilege model entirely. Lower priority than it looks, because narc can
   already diagnose Windows *hosts* from Linux.

Open an issue before starting either — a half-finished port that silently reports wrong
answers is worse than no port at all.
