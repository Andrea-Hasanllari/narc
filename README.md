# narc

**One command tells you what's broken on your network, and the exact command to fix it.**

*The tool that snitches on your network.*

[![CI](https://github.com/Andrea-Hasanllari/narc/actions/workflows/ci.yml/badge.svg)](https://github.com/Andrea-Hasanllari/narc/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/Andrea-Hasanllari/narc.svg)](https://pkg.go.dev/github.com/Andrea-Hasanllari/narc)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](LICENSE)
![Linux only](https://img.shields.io/badge/platform-linux-informational)

![narc doctor finding a socket leak and printing the fix](docs/narc-doctor.gif)

<details>
<summary>the same thing as text</summary>

```console
$ narc doctor
narc · doctor · laptop · 192.168.1.0/24 · via wlp3s0   1s

⚠ 1 critical

 1  CRITICAL  python3(157) is leaking sockets — 15 in CLOSE_WAIT
      → app is not close()ing sockets — restart it: kill 157   (or: systemctl restart <svc>)

✓ 3 links with no physical-layer errors
  Wi-Fi wlp3s0: -68 dBm (fair) · 263.3 Mbit/s up · 5 GHz · 24% retried since joining
  no address conflicts among 1 neighbour in the ARP cache
  gateway 192.168.1.254 reachable, 1.4ms · internet reachable over IPv4 (8.8.8.8 in 5.1ms)
  IPv6 works (2001:4860:4860::8888 in 5ms) · traffic to the internet leaves by wlp3s0, MTU 1500
  2 DNS resolvers answering · no captive portal: plain HTTP reaches the internet unmodified
  clock is in sync (within 1s of the internet) · no listen-queue overflows
  TCP retransmits 0.0% (0 of 334 segments in 1s) · conntrack 0% full (339 of 262144)
  9 local listeners, no TLS certificates to expire · narc has every capability it needs
```

</details>

That recording is real output against a genuine socket leak — reproduce it with
[`docs/demo/record.sh`](docs/demo/). It is recorded inside a container, which is why the
remedy reads `systemctl restart <svc>`: unit attribution needs the host's cgroup tree, and a
container can't see it. On a real host that line names the actual unit — see
[who owns a socket](docs/conns.md).

Run `narc` on its own and you get the [live console](docs/console.md):
the same checks as tabs, re-running, with `why` one key away from any host or
connection.

No daemon, no database, no install — one static Go binary you carry on a USB stick.
Every finding comes with a fix, and **narc never runs it for you**: it diagnoses,
you remediate.

When you already know *what* is broken and need to know *which layer*:

```console
$ narc why 127.0.0.1:55432
...
✗ verdict: the network is fine and 127.0.0.1:55432 is accepting connections. the database is blocked: pid 110 is holding up 3 sessions.
```

[`narc why`](docs/why.md) walks name → route → port → TLS → app →
dependency, plus what this host is doing to that peer, and names the layer that
broke. Most of an incident is spent ruling out the layers that turn out to be
fine.

**Platform: Linux (amd64 / arm64).** By decision, not omission — narc's depth comes
from Linux kernel surface (socket→PID attribution, netlink, the remediation catalog)
that has no portable equivalent. Rationale and the full port surface:
[PORTING.md](PORTING.md).

**[examples.md](examples.md) is the fastest way in** — every use case organised by
what just happened to you ("it's intermittent", "it worked yesterday", "two
machines, one broken"), with real captured output and the exact next command.

[CHANGELOG.md](CHANGELOG.md) is the user-facing history, and
[CONTRIBUTING.md](CONTRIBUTING.md) explains the one rule (*verify against real state*)
and how to build without a Go toolchain.

---

## How narc differs from the tools you already have

narc doesn't replace any of these. It answers a question none of them do:
**which layer is broken, and what do I type to fix it.**

| | what it tells you | what narc adds |
|---|---|---|
| `nmap` | what's listening on a host | *why* you can't reach it — and whether the fault is DNS, route, MTU, TLS, the app or the dependency behind it |
| `ss` / `netstat` | the socket table | which **systemd unit** owns each socket, which ones are anomalies, and the half-open ones whose peer is already gone |
| `ethtool` / `ip -s link` | interface counters | counters judged as *change over a window*, correlated with everything above the wire, with the cable-vs-ring-buffer distinction made for you |
| `mtr` / `traceroute` | the hop list | whether the path is **silently** eating large packets — the MTU blackhole that looks perfectly healthy at every other layer |
| `pg_activity` / `pg_stat_activity` | database internals | the same facts folded into one verdict with the network, so "the network is fine and the database is blocked" is one sentence |
| `arp` / `ip neigh` | the ARP cache | duplicate addresses and netmask disagreements, sampled over time so a VRRP failover isn't mistaken for a conflict |
| Nagios / Zabbix / Prometheus | that something is wrong, continuously | what is wrong, once, on a machine you just walked up to — no agent, no server, no config |
| `netdisco` | a persistent inventory | a stateless one-shot you carry on a USB stick |

Three things narc does that none of them do at all:

- **Names the first broken layer and stops.** A dead route is not also reported
  as a database problem.
- **Says what it could not check.** A gap never renders as health — that's what
  [`narc bundle`](docs/bundle.md)
  is built around.
- **Prints the fix, and never runs it.** Every finding carries a
  copy-pasteable `→` line, including the actual systemd unit name.

---

## The commands

Each one has a page with a real run, how to read it and its flags. Start with `doctor`; the rest are for when you already have a question.

| The question | Command | Page |
|---|---|---|
| Is anything wrong here? | `narc doctor` | [doctor](docs/doctor.md) |
| Which layer broke on the way to that host? | `narc why db-prod:5432` | [why](docs/why.md) |
| It only fails sometimes. When? | `narc why db-prod:5432 --every 30s` | [why](docs/why.md#when-it-comes-and-goes) |
| Where do packets go, and do large ones arrive? | `narc path db-prod` | [path](docs/path.md) |
| Which process or unit holds these sockets? | `narc conns` | [conns](docs/conns.md) |
| Is the database blocked, and by whom? | `narc db pg` | [db](docs/db.md) |
| Is it the cable, the port or the driver? | `narc nic` | [nic](docs/nic.md) |
| Do two devices claim one address? | `narc conflicts` | [conflicts](docs/conflicts.md) |
| What is on this network? | `narc subnet 192.168.1.0/24` | [subnet](docs/subnet.md) |
| What changed on it since the last sweep? | `narc log 192.168.1.0/24` | [log and diff](docs/snapshots.md) |
| What changed on this machine since it worked? | `narc baseline save` · `narc drift` | [baseline and drift](docs/baseline.md) |
| One works, one doesn't. What differs? | `narc compare good broken` | [compare](docs/compare.md) |
| What happened, and in what order? | `narc timeline` | [timeline](docs/timeline.md) |
| What does the PLC itself say? | `narc ot 10.4.0.10 --yes` | [ot](docs/ot.md) |
| How do I hand all this to someone else? | `narc bundle` | [bundle](docs/bundle.md) |
| Can I leave it open on a screen? | `narc` | [the console](docs/console.md) |

Exit status everywhere: **0** clean, **1** worth knowing, **2** broken, **64**
wrong command line, **69** narc could not do the job
([the table](examples.md#exit-codes)). The commands that report
something take `--json`.

---

## Install

```bash
curl -sSfL https://raw.githubusercontent.com/Andrea-Hasanllari/narc/main/install.sh | sh
```

Downloads the release for your architecture, **verifies its SHA256 against the
published checksums**, and installs to `~/.local/bin` (override with `BINDIR=`).
No root needed.

Other ways:

```bash
go install github.com/Andrea-Hasanllari/narc@latest    # needs Go 1.26+
```

Or grab a tarball from [Releases](https://github.com/Andrea-Hasanllari/narc/releases)
and check it:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

The checksums are signed by the release workflow. With [cosign](https://docs.sigstore.dev/)
you can check that nobody else made them, here for v0.1.0:

```bash
cosign verify-blob SHA256SUMS --signature SHA256SUMS.sig --certificate SHA256SUMS.pem \
  --certificate-identity https://github.com/Andrea-Hasanllari/narc/.github/workflows/release.yml@refs/tags/v0.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

**Linux only, by decision.** The installer refuses to run on macOS or Windows
rather than putting a binary there that every collector would decline to use —
narc's depth is Linux kernel surface with no portable equivalent
([PORTING.md](PORTING.md)). You can still diagnose Linux hosts *from* those
platforms once narc is on one of them.

### Build from source

```bash
./build.sh --dev     # ./narc for this machine
./build.sh           # static release builds → dist/ (linux amd64 + arm64, SHA256SUMS)
```

**No Go toolchain needed.** If `go` isn't on your PATH, `build.sh` re-runs itself
inside a `golang:1.26` container via podman (or docker, not tried yet) — nothing to install, and
the output is owned by you, not by container root. With a local Go it just uses
that instead. Either way it's a few seconds after the first run, which warms a
module cache in `~/.cache/narc-go`.

If you'd rather use Go directly: `go build -o narc .`

Put the binary on your `PATH` — `install -m 755 narc ~/.local/bin/` needs no root —
and re-run that after each rebuild. Shell completions for bash, zsh and fish are in
[`completions/`](completions/) (bash:
`source completions/narc.bash` from `~/.bashrc`).

**No root needed** on most distributions. narc uses the kernel's unprivileged ICMP
and ICMPv6 sockets, which work wherever `net.ipv4.ping_group_range` includes your
group (the default on Fedora, Ubuntu, Debian, Arch) — so RTT, loss, the hop walk and
the MTU probe are all real. Where it isn't permitted, ICMP reports nothing and
liveness falls back to TCP; `narc caps` tells you which you got.

Root adds two things: `conns` can name the processes of **other users** (the systemd
unit is attributed for everyone either way), and the host detail's OS fingerprint
(`nmap -O`). You never need root on the targets.

```bash
narc caps        # what's available on this host, and what each gap costs you
```

Run this first if a column looks empty. The two most common gaps aren't about the
OS at all: **ICMP not permitted** for your group (`ping_group_range`, so silent hosts
that only answer ping are missed) and **nmap not installed** (`--deep` and the host
detail's service versions fall back to native identification and a banner grab).

### See it working

A scripted lab stages every failure narc diagnoses — a real Postgres lock queue,
real expired certificates, real leaked sockets, a real MTU blackhole — all
rootless:

```bash
docs/demo/lab.sh up          # ~15s; builds narc first if you haven't
docs/demo/lab.sh scenarios   # the tour, with what each command should show
docs/demo/lab.sh down
```

Full walkthrough: [docs/demo/LAB.md](docs/demo/LAB.md).

### What it leaves on disk

Two things: the history of your subnet sweeps, and the baselines you save. Both
hold hostnames and MACs of the networks you were on. `narc snapshots purge --yes`
removes the first and `narc baseline rm <name>` one of the second. See [What narc stores](docs/snapshots.md#what-narc-stores-and-how-to-get-rid-of-it).

---

## Roadmap (short version)

**Shipped:** the live console (bare `narc`) · `doctor` triage, including the
uplink beyond the gateway, IPv6 health, listen-queue overflows, retransmits,
conntrack, Wi-Fi, route sanity, the clock and captive portals · `why`
layer-walking root cause, with HTTP timing and `--every` to catch a fault that
comes and goes · M4 `path` (hops and MTU blackholes over IPv4 and IPv6, resolver
disagreement) · M1 subnet dashboard, with MAC vendors · M2 DB health (open/idle
txns, blocking chains, orphan rollbacks/2PC, replication lag —
Postgres/MySQL/MSSQL) · M2.5 `conns` (netlink `sock_diag`, socket → systemd unit,
half-open dead peers) · M3 host detail · snapshot history (`log`/`diff`) · **M7
in full** — `nic`, `baseline`/`drift`, `conflicts`, `compare`, `timeline`,
`bundle`, read-only OT identification (`ot`) · agentless SSH collection for
`baseline save --host`.

**Next, and bigger than what's left in the lists:** the rest of "reach" — the
SSH transport already collects baselines, but `doctor`, `conns` and `why` still
only run on the host they diagnose — and M5's switch-port map, since every
conflict narc reports ends with "now find which port that MAC is on".

**Not done, and said plainly:** narc has never been run against real industrial
equipment, failing physical hardware, a real address collision, or a real second
host over SSH. The Wi-Fi checks have only seen one healthy link, and the captive
portal, VPN and clock checks were staged, not met. Every staged case is in
[`docs/demo/`](docs/demo/), and those scripts say so themselves. Replica lag on
SQL Server has not been tried on a real one, and
[can be wrong](docs/db.md) when the database is quiet.

---

## License

Copyright (C) 2026 Andrea Hasanllari

narc is free software: you can redistribute it and/or modify it under the terms of
the GNU General Public License as published by the Free Software Foundation, either
[version 3](LICENSE) of the License, or (at your option) any later version. It comes
with no warranty.

Using it, also at work, asks nothing of you. If you pass it on, changed or not, the
source goes with it under the same terms. The libraries inside the binary keep their own
licences: [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).
