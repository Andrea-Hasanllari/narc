# narc

**One command tells you what's broken on your network, and the exact command to fix it.**

*The tool that snitches on your network.*

[![CI](https://github.com/Andrea-Hasanllari/narc/actions/workflows/ci.yml/badge.svg)](https://github.com/Andrea-Hasanllari/narc/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/Andrea-Hasanllari/narc.svg)](https://pkg.go.dev/github.com/Andrea-Hasanllari/narc)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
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
[who owns a socket](#conns--socket--connection-inspector).

Run `narc` on its own and you get the [live console](#the-console--narc-on-its-own):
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

[`narc why`](#why--which-layer-broke) walks name → route → port → TLS → app →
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
  [`narc bundle`](#bundle--one-file-and-an-honest-list-of-what-it-doesnt-know)
  is built around.
- **Prints the fix, and never runs it.** Every finding carries a
  copy-pasteable `→` line, including the actual systemd unit name.

---

## Install

> **No release has been tagged yet**, so the installer and `go install …@latest`
> below have nothing to fetch. Until then, [build from source](#build-from-source)
> — one command — and copy `./narc` onto your `PATH`.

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
inside a `golang:1.26` container via podman or docker — nothing to install, and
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

narc's only on-disk state is the subnet sweep history, which exists so it can
answer "what changed since I was last here?". It holds hostnames and MACs of the
networks you swept — `narc snapshots` lists it and `narc snapshots purge --yes`
removes it. See [What narc stores](#what-narc-stores-and-how-to-get-rid-of-it).

---

## The console — `narc` on its own

```bash
narc            # on a terminal; `narc ui` is the same
```

Every command below also runs on its own, but most of the time you want them
together. The console opens on **Doctor**, which re-runs on an interval
(`--every`, default 30s) and logs each finding the moment it appears or clears —
leave it open on a screen to catch the fault that comes and goes.

| Key | |
|---|---|
| `1` `2` `3` `4` `5` / `tab` | **Doctor** · **Hosts** (sweeps the local subnet when first opened) · **Conns** (one row per app) · **Path** · **DB** (the database in `$NARC_DSN`) |
| `y` | `why` — walk every layer to the host or connection under the cursor, in an overlay (`r` re-walks, `esc` closes) |
| `h` | hops — open the live Path tab on it: every hop re-walked each second, per-hop loss and latency, and the MTU verdict |
| `?` | every key the console answers (on Hosts and Conns, that tab's own list) |
| `q` / `ctrl+c` | quit |

The **DB** tab is [`db --watch`](#db--database-health-one-shot) on the database
`$NARC_DSN` names. It connects when you first open it, reads only while it is on
screen, and does not retry a failed connection by itself (`r` does). Doctor stops
logging in too once the database has refused the user or password: a console left
open must not be the reason an account is locked.

Inside a tab its own keys still work: the Hosts keys are under
[Keys](#keys-tui), the Conns keys under [`--watch` panels](#keys---watch-panels).
Piped or redirected, bare `narc` prints the usage instead and exits 64 (a usage
error), so a script never starts a full-screen program by accident.

---

## `doctor` — start here

One command, no arguments. narc works out where this machine sits (interface,
subnet, default route, resolvers), runs every cheap check concurrently under one
deadline, and gives you a ranked verdict.

```bash
narc doctor
```

What it checks: **socket anomalies** (CLOSE_WAIT leaks, port exhaustion, SYN
storms, half-open peers, with the owning process), the **physical links**
([`nic`](#nic--the-layer-underneath-all-the-others)), **address conflicts**
([`conflicts`](#conflicts--the-its-intermittent-faults)), **default-route
reachability**, **DNS resolvers**, **TLS certificate expiry on this host's own
listeners**, **database health** if `$NARC_DSN` is set, and **narc's own
capabilities** — so a gap in what narc could see never reads as health.

And the faults most people actually have, all without root:

| Check | How | The sentence it can say |
|---|---|---|
| beyond the gateway | tcp/443 to 1.1.1.1 and 8.8.8.8 | "nothing beyond the gateway answers — the LAN is fine, the uplink is not" |
| IPv6 | the same over IPv6, when this host has a v6 route | "IPv6 is routed here and broken — applications try it first and stall" |
| listen queues | `ListenOverflows` sampled over 1 s, with the full listener named | "nginx(812) on :443 is dropping connections" |
| retransmits | `RetransSegs ÷ OutSegs` over the same second | "19% of TCP segments are being retransmitted — the path is losing packets" |
| conntrack | `nf_conntrack_count` against `_max` | "conntrack table is 97% full — new connections are being dropped" |
| Wi-Fi | nl80211: signal, negotiated rate, retries over the second | "Wi-Fi signal on wlan0 is very weak (−81 dBm)" |
| routes | the kernel's own choice of egress per family, and the main table | "IPv4 goes through wg0 (wireguard), but IPv6 leaves by wlan0 — around it" |
| captive portal | one plain-HTTP request to `cp.cloudflare.com/generate_204` | "you are behind a login page — the network redirects web requests to login.hotel.example" |
| clock | the kernel's sync flag (`adjtimex`), and that answer's `Date` | "the clock is 10 minutes behind" |

Counters are judged on what changed while narc watched, never on since-boot
totals. A gateway that ignores ping while traffic flows through it is reported as
exactly that, not as down. A network that is meant to be offline (a lab, an OT
cell) gets a warning, not a critical, and a host configured for a proxy gets a
note. The portal request goes to Cloudflare, which the uplink probe already
contacts; doctor talks to no one else.

Severity means something specific, because a tool that cries wolf gets uninstalled:

| | meaning |
|---|---|
| `CRITICAL` | broken **now**, and the remedy applies now |
| `WARNING` | degraded, or will break soon — act today |
| `NOTE` | changed, or narc couldn't look |

**Every finding carries a `→` fix line.** That's enforced in the code: a finding
can't be constructed without a remedy.

### In scripts and cron

```bash
narc doctor --json | jq '.findings[] | select(.severity=="critical")'
```

Exit status: **0** clean · **1** warnings · **2** critical.

```bash
narc doctor --quiet || notify-send "narc found problems on $(hostname)"
```

### Folding the database in

Set `$NARC_DSN` and database health joins the same verdict as the network and
socket layers — the cross-layer correlation is the reason these live in one binary:

```console
$ NARC_DSN="$PROD_DSN" narc doctor
✓ 1 DNS resolver answering · postgres db01:5432 healthy — no blocking, no idle
  transactions · 16 sockets, no leaks, port pressure or half-open peers
  gateway 192.168.1.254 reachable, 2.8ms
```

### `doctor` flags

| Flag | Default | Meaning |
|---|---|---|
| `--json` | off | machine-readable report; severities are stable names |
| `--timeout` | 15s | whole-run budget |
| `--quiet` | off | findings only — omit the passed-check summary |

---

## `why` — which layer broke

`doctor` asks "is anything wrong here?". `why` is for when you already know
something is broken and can name it:

```bash
narc why db-prod.corp.lan:5432
```

It walks every layer between this host and that destination — name resolution,
route, port, TLS, application, the dependency's own health — plus what *this*
host is doing to that peer, and ends in one sentence naming the layer that broke.

A real run against the lab's Postgres with a staged lock queue
(`docs/demo/lab.sh block`, then `NARC_DSN="$(docs/demo/lab.sh dsn)"`):

```console
$ narc why 127.0.0.1:55432
narc · why · 127.0.0.1:55432   800ms

DNS  127.0.0.1                           · literal address, nothing to resolve
L3   reachability                        ✓ <100µs, 0% loss
L4   tcp/55432                           ✓ open, 100µs handshake
TLS  —                                   · not TLS
APP  PostgreSQL                          ✓ answering: PostgreSQL, no TLS
DEP  postgres @ 127.0.0.1                ✗ 4 blocking edges (3 sessions waiting)
        → pid 110 is the root — inspect it first, then SELECT pg_cancel_backend(110)
SELF sockets from here                   ✓ no open sockets from this host to the target

✗ verdict: the network is fine and 127.0.0.1:55432 is accepting connections. the database is blocked: pid 110 is holding up 3 sessions.
```

**That last line is the point.** Most of an incident is spent eliminating layers
that turn out to be fine; "is it the network?" is the question that costs the
most time. This answers it in one command.

### What each layer rules in or out

The walk is ordered, and the *first* broken layer is the culprit — everything
after it is a symptom, so narc marks those `not reached` rather than piling on.

| Layer | Answers |
|---|---|
| `DNS` | does the name resolve, and to what — including when it resolves to several addresses |
| `L3` | is the host reachable at all — and does the path silently eat large packets ([MTU blackhole](#the-mtu-blackhole)) |
| `L4` | is the port open, **refused**, or **filtered** — three different teams |
| `TLS` | is there a certificate, and is it about to end your week |
| `APP` | is something actually answering, or is the listener wedged behind an open socket — and for HTTP, one timed `GET`: status, redirect, and where the time went |
| `DEP` | if the target is a database narc has credentials for: is *it* the problem |
| `SELF` | what this host holds toward that peer — the far end can be healthy while you leak sockets at it |

Two distinctions do most of the work:

- **Refused vs. filtered.** A refusal proves the host is up and nothing is
  listening — that's the service. Silence with the host answering pings is a
  firewall. narc says which, and the verdict names the right one.
- **A completed TCP handshake proves L3**, whatever ICMP did. A host that filters
  pings but serves traffic is healthy, and narc reports it that way instead of
  calling the network broken.

And the rule inherited from `doctor`: **if narc couldn't send ICMP, it says so
rather than guessing.** An unanswered probe from a tool that was never able to
ask is not evidence of anything.

### "It's slow"

When the port speaks HTTP, narc makes one `GET` (the path of a pasted URL, or
`/`) over the same address the other rows measured, doesn't follow redirects, and
splits the time:

A real run against a staged server that sleeps 2.5 s before answering:

```console
$ narc why http://127.0.0.1:18081/slow
narc · why · 127.0.0.1:18081   3.3s

DNS  127.0.0.1                           · literal address, nothing to resolve
L3   reachability                        ✓ 100µs, 0% loss
L4   tcp/18081                           ✓ open, 100µs handshake
TLS  —                                   · not TLS
APP  BaseHTTP 0.6                        ⚠ GET /slow: first byte took 2.5s — the server is slow, not the network
        → the network part took 70µs; the wait is inside the application — check its slow-request log and the upstreams it calls
        · connect 70µs · first byte 2.5s · 292 KB in 230µs
DEP  —                                   · not a database port
SELF sockets from here                   ✓ no open sockets from this host to the target

⚠ verdict: the request reached 127.0.0.1:18081 in 70µs and then waited 2.5s for the first byte. the server is slow, not the network.
```

Against a real site the same line reads `DNS 7.9ms · connect 24ms · TLS 26ms ·
first byte 456ms · 141 KB in 73ms` (github.com, 2026-11-20), and is just numbers.

It says that only when the wait is over a second *and* more than three times the
network's share. A 1.3 s first byte behind a 1.3 s satellite handshake is the
network, and narc leaves it as a number. A request that is never answered is
"the application is stuck"; a `5xx` to the real request is "the application is
erroring". The body read stops at 1 MB.

### Without a port

```bash
narc why 10.0.0.5
```

Answers "can I reach this box at all" and lists what's listening. When 443 is
open — else 80 — it then walks TLS and the application there, as if you had
typed `:443`, and the header says so:

```text
narc · why · google.com   1.4s
  google.com → 2a00:1450:4025:1807::8b
  no port named — TLS and APP speak for :443

DNS  google.com                          ✓ 2a00:1450:4025:1807::8b (4 IPv6 · 1 IPv4)
L3   reachability                        ✓ 6.9ms, 0% loss
L4   common ports                        ✓ open: 80,443 · TLS and APP walked on 443
TLS  *.google.com                        ✓ trusted, covers the name, 49 more days, issuer "WE2"
APP  gws                                 ✓ 301 → https://www.google.com/ · DNS 8.5ms · connect 6.8ms · TLS 33ms · first byte 327ms · 220 B in 70µs
DEP  —                                   · not a database port
SELF sockets from here                   ✓ no open sockets from this host to the target

✓ verdict: everything narc can see between here and google.com is healthy.
```

With neither open, it stops at the list and suggests a port that is. Name a
port to walk a different service.

### Folding in the database

Set `$NARC_DSN` (or `--dsn-file`) and the `DEP` row becomes the target
database's own health, in the same verdict as the network layers. This is where
`db` earns its place inside one binary — no tool that knows only one of those
layers can say "the network is fine, the database is blocked".

narc **refuses to use a DSN pointing somewhere other than the target**, and says
so, rather than reporting another server's health as this one's. A DSN aimed at
exactly the target host and port also tells narc the engine, which is how a
database on a non-standard port (pgbouncer on 6432, a forwarded 55432) still
gets a `DEP` row.

### When it comes and goes

The fault that matters is often gone by the time anyone types the command.
`--every` walks again on an interval and prints only when the answer changes —
the exit status, the culprit, or any layer's status; never a latency or a count,
which differ on every run. On a terminal one line under the last answer says
the watch is alive; in a pipe or a log, only the changes appear.

```text
── 19:45:43 · walking 127.0.0.1:8080 every 3s; printing only when the answer changes
  …the full walk…
── 19:45:52 · changed: broken at L4 → healthy (was broken at L4 for 9s)
  …the full walk…
  · 19:45:55 · run 5 · healthy since 19:45:52 · next in 2s
```

```bash
narc why https://api.internal --every 30s --exec 'notify-send "api: $NARC_WHY_ANSWER"'
narc why db-prod:5432 --every 10s --until-change; echo $?   # waits for the next change
narc why db-prod:5432 --every 1m --json >> why.jsonl       # one report per change
```

`--exec` runs through `/bin/sh` on each change (not on the first walk), with
`NARC_WHY_TARGET`, `_ANSWER`, `_PREVIOUS`, `_CULPRIT`, `_VERDICT`, `_EXIT` and
`_PREVIOUS_EXIT` set and the new report as JSON on stdin. Nothing from the
report is put into the command line. A hook is killed after a minute (or the
interval, if longer). Interrupted, the watch exits with the last answer's status.

A database login that is refused is not tried again on the next walk, since that is how
accounts get locked. Start the watch again once the login is fixed.

### `why` flags

| Flag | Default | Meaning |
|---|---|---|
| `--json` | off | machine-readable report; `.culprit` is always present |
| `--timeout` | 10s | whole-walk budget |
| `--no-self` | off | skip the local socket correlation |
| `--no-path` | off | skip the path-MTU probe and the hop walk |
| `--dsn-file` | — | read the database connection string from a file (`-` for stdin) |
| `--deep` | off | also run `nmap -sV` for a product/version string (adds seconds; needs nmap) |
| `--every` | — | walk again on this interval (≥ 1s), printing only changes |
| `--until-change` | off | with `--every`: exit at the first change |
| `--exec` | — | with `--every`: run a command on each change |

Exit status: **0** healthy · **1** degraded · **2** broken — same contract as
`doctor`, so both work from cron and CI.

```bash
narc why db-prod:5432 --json | jq -r '.culprit'   # DEP
```

---

## `path` — what's between here and there

```bash
narc path db-prod.corp.lan
```

Three things no other narc command can see: where packets actually go, the
**real** path MTU, and whether the resolvers agree about where the target is.
No root — narc uses Linux's unprivileged ICMP and ICMPv6 sockets. A name is
walked over the family this host's applications try first (IPv6 when there is a
route for it), the same path `narc why` walks; `-4` / `-6` pick the other.

```console
$ narc path 8.8.8.8
narc · path · 8.8.8.8   884ms

  1     1.81ms  _gateway (192.168.1.254)
  2     6.07ms  198.51.100.32
  3          —  * no answer
  4     6.33ms  172.253.72.111
  5     6.24ms  108.170.233.57
  6 ✓   5.48ms  dns.google (8.8.8.8)

* a router that doesn't answer probes — common, and harmless when the hops after
  it do

✓ MTU   carries the full 1500-byte interface MTU
```

### The MTU blackhole

This is why the command exists. A link with a smaller MTU whose ICMP
"fragmentation needed" is filtered lets the TCP handshake complete and then
swallows every full-size segment. **The connection opens and then hangs**, while
every other layer — ping, port, TLS, the application — reports perfect health.

```console
$ narc path 10.99.1.2
narc · path · 10.99.1.2   6.7s

  1       60µs  10.99.0.2
  2 ✓     26µs  10.99.1.2

✗ MTU   packets above 1284 bytes vanish and nothing reports why (interface MTU
        is 1500) — an ICMP 'fragmentation needed' is being filtered
      → clamp MSS to the path: iptables -t mangle -A FORWARD -p tcp --syn -j
        TCPMSS --set-mss 1244 (or find the hop filtering ICMP type 3 code 4)
```

Over IPv6 the missing message is "packet too big" (ICMPv6 type 2), and since IPv6
routers never fragment, filtering it breaks every full-size packet. narc says so
and names `ip6tables`, with an MSS 20 bytes smaller for the longer header.

narc is careful about that word, because a false blackhole would send you hunting
a firewall that doesn't exist. Two things are ruled out before it uses the label:

- **A signalled smaller MTU is not a blackhole.** If a hop sends "fragmentation
  needed", PMTU discovery is working — normal on tunnels and PPPoE — and narc
  reports the smaller MTU as a fact rather than a fault.
- **A local refusal is not path loss.** If this host's own kernel declines to
  send a probe, narc never tested the path and says so instead of blaming it.
  (Loopback advertises a 65536 MTU — one byte more than an IP packet can hold —
  which made an earlier version call every loopback target a blackhole.)

Reproduce the real thing with [`docs/demo/mtuhole.sh`](docs/demo/), which stages
one in a private namespace with no root.

`narc why` runs this probe too, so a blackholed path is named as one instead of
being mistaken for a filtered port.

### Resolver disagreement

Every configured nameserver is asked where the target is, in parallel. When they
answer differently — split-horizon DNS, a stale cache — everything is up and
half your clients still can't find the service. Resolvers that don't answer are
excluded rather than counted as disagreement.

### `path` flags

| Flag | Default | Meaning |
|---|---|---|
| `-4` / `-6` | the family applications use | walk the name's IPv4 / IPv6 address |
| `--json` | off | machine-readable report |
| `--max-hops` | 30 | stop after this many hops |
| `--probe-timeout` | 800ms | per-hop wait |
| `--no-resolve` | off | don't reverse-DNS the hops |
| `--no-mtu` | off | skip the path-MTU probe |
| `--no-hops` | off | probe MTU only |

Exit status: **0** clean · **1** worth knowing · **2** the path is broken.

---

## `nic` — the layer underneath all the others

Every other narc command sits on top of the physical layer and none of them can
see it. `narc why` walks DNS → L3 → L4 → TLS → APP → DEP and blames the first
broken layer — but its first layer is DNS. A crushed cable, a corroded
connector, a run of unshielded copper beside a motor drive, a port that
negotiated half-duplex: all of them report as **healthy at every layer narc
looks at**, because the frames that survive are perfectly good frames. narc then
blames something upstream.

```bash
narc nic
```

```
narc · nic · fedora   sampled over 3s

IFACE        STATE      SPEED       DUPLEX     MTU   RX ERR   TX ERR
veth0        up         10000 Mb/s  full      1500        0        0
veth1        up         10000 Mb/s  full      1500        0        0

 1  ✗ CRITICAL  veth0 link flapped 2 times during a 3s observation
      the link went down and up while narc watched, which means it is doing so continuously.
      Every flap resets the switch's MAC table entry and drops every session through it.
      evidence: carrier_changes +2 in 3s (4 since boot), carrier now true
      → check veth0's cable and both connectors for damage or vibration, then the
        transceiver, then the switch port. If it correlates with machinery starting,
        treat it as an EMI or bonding problem, not a network one
```

On a Wi-Fi interface SPEED is the radio's negotiated rate (`390 Mb/s`) and a
SIGNAL column appears (`-66 dBm`); a radio has no duplex. `doctor`'s Wi-Fi check
judges both.

What it names:

| Finding | What it means | Why it's hard to spot otherwise |
|---|---|---|
| **wire errors** | CRC / frame / length errors — damaged cable, connector, transceiver, or electrical interference | TCP retransmits around them, so the app sees latency and stalls, never errors |
| **duplex mismatch** | late collisions, which cannot happen on a correctly negotiated link | works fine while idle, collapses under load — routinely misfiled as a software problem |
| **host drops** | frames arrived intact and *this machine* lost them: ring buffer or CPU | same symptom as a wire error, completely different fix |
| **link flap** | the link went down and up while narc watched | each flap resets the switch's MAC table and drops every session through it |
| **lost link** | up, no carrier, and it *had* carried traffic | distinguished from a spare port nobody ever plugged in |

**Two rules make the output worth reading.**

*Slopes, not totals.* 4 million CRC errors accumulated over 400 days is noise;
200 in the last ten seconds is the fault. narc samples twice and judges the
change — so a counter left over from a cable someone already replaced stays
quiet. Totals are shown as context, never as the finding. This is why the
command takes a couple of seconds; `--interval 0` gives you lifetime totals and
says plainly that it can no longer tell the two apart.

*Corroborate before escalating.* Half-duplex on its own may be deliberate on old
equipment, so it's a warning. Half-duplex **with late collisions** is a
mismatch — a late collision is by definition detected after the slot time, which
is the wire telling you the two ends disagree — so that's critical. Likewise, a
100 Mb/s link is only ever a note: narc cannot know what the port is *supposed*
to run at, and 100 Mb/s is correct for a great deal of industrial equipment.

No root needed — everything is a small text file under `/sys/class/net`, and no
packets are sent. `narc doctor` runs the same checks with a shorter window and
surfaces anything critical on its front page.

| Flag | Default | Meaning |
|---|---|---|
| `--interval` | `2s` | window between the two samples; a longer one catches intermittent faults. `0` = lifetime totals only |
| `--all` | off | include loopback and virtual interfaces |
| `--json` | off | machine-readable, with every counter and the evidence per finding |

Exit status: **0** clean · **1** worth knowing · **2** a physical fault.

Reproduce all of it with [`docs/demo/nicfault.sh`](docs/demo/), which stages real
link faults in a rootless namespace — `healthy`, `flap`, `lost`, `unused`,
`doctor`.

---

## `conflicts` — the "it's intermittent" faults

Some failures never point at their own cause. Connections work, then don't, then
do; nothing correlates; every layer tests fine. Almost always it's one of these,
and almost nobody thinks to look:

```bash
narc conflicts
```

```
narc · conflicts · 14 neighbours   4 samples over 3s

 1  ✗ CRITICAL  10.9.9.50 is claimed by 2 different devices
      two machines are answering for the same address, so traffic goes to whichever
      replied last. It is the classic result of configuring a replacement device
      from a photograph of the old one.
      evidence: MACs 52:54:00:aa:00:01 (QEMU/KVM virtual NIC) and 52:54:00:bb:00:02 (QEMU/KVM virtual NIC) on eth0, all within 3s
      → find both devices and change one: `ip neigh show 10.9.9.50` here, then the
        switch's MAC-address table to get the port for each
```

| Finding | What it means |
|---|---|
| **duplicate IP** | two devices answering for one address — traffic goes to whichever replied last |
| **stolen address** | something else answering for an address *this host* owns |
| **netmask disagreement** | a device on this wire using an address from another network: someone's mask is wrong, or two networks share a segment |
| **shared MAC** | one device answering for several addresses — usually a router doing proxy ARP, so it's only ever a note |

It reads the ARP cache, which holds only the devices this host has exchanged
traffic with — on a quiet laptop, just the router. A clean result says how many
neighbours it covered; sweep first (`narc subnet <CIDR>`) to check the whole
segment.

It reads the kernel ARP cache, which narc's own sweep populates. **No packets are
sent.** If the cache is empty there's nothing to check, and narc says so rather
than reporting a clean result — run `narc subnet <CIDR>` first.

**The hard part is not crying wolf.** A duplicate address looks exactly like
three legitimate things, and a tool that confuses them gets switched off:

- **VRRP / HSRP / CARP failover** moves a virtual address between routers *on
  purpose*. narc knows the reserved OUIs and reports a failover as a failover —
  without that, every redundant gateway raises a permanent false alarm.
- **A DHCP lease** moving to a new machine also changes the MAC, but slowly. A
  duplicate flaps within *seconds*, because both devices answer every ARP
  request. narc judges only what changes inside its own window, so last
  Tuesday's reassignment stays invisible.
- **A router doing proxy ARP** legitimately answers for addresses it doesn't own.

`narc doctor` runs the same checks with a shorter window and suppresses the
notes — a finding that's permanently present on every normal network is one
people learn to ignore.

| Flag | Default | Meaning |
|---|---|---|
| `--interval` | `3s` | observation window; longer catches a slower flap |
| `--samples` | `4` | ARP cache reads across the window |
| `--json` | off | machine-readable |

Exit status: **0** clean · **1** worth knowing · **2** an address conflict.
Reproduce every case with [`docs/demo/conflicts.sh`](docs/demo/).

---

## `baseline` / `drift` — what changed since it worked

The single most useful question in a static network, and the one narc could not
answer before: **what is different now?**

An industrial network is the ideal case, because it doesn't move. The same forty
devices, the same open ports, the same certificates, every day for years. On a
network like that, anything new is either the fault or the cause of it — and
nobody remembers what the port list looked like eight months ago. narc does.

**Take the baseline the day the line is signed off and working.** That's the
whole trick. A baseline captured during an outage records the outage.

```bash
narc baseline save --note "line 3 HMI, commissioned"
narc baseline save --sweep 10.4.0.0/24     # also inventory the segment
```

Then, whenever something is wrong:

```console
$ narc drift
narc · drift · default   taken 34 days ago
  line 3 HMI, commissioned

 1  + listener  tcp 0.0.0.0:48222 (mystery.service)
      not listening at baseline
      something is accepting connections that wasn't when this machine was signed
      off — new software, a re-imaged device, or something nobody approved
 2  ~ link      eth0
      speed 1000 → 100 Mb/s
      the link negotiated slower than at baseline — 1000BASE-T falls back to
      100 Mb/s when a cable pair breaks, so suspect the cable before the config
 3  ↑ link      eth0
      4210 damaged frames since the baseline (34 days ago)
      frames have been arriving corrupted since commissioning — a cable,
      connector or transceiver has been degrading, not failing suddenly
```

That third line is one narc **cannot** produce any other way. [`narc nic`](#nic--the-layer-underneath-all-the-others)
only ever compares two samples seconds apart, so a cable that has been slowly
failing for months looks perfectly healthy to it. Against a baseline it's
obvious.

**What counts as drift**, and what deliberately doesn't:

| Reported | Not reported |
|---|---|
| a port that's listening now and wasn't (**the highest-value line**) | a host that missed a ping — that's a flap, not a change |
| a service that stopped listening | a resolver list that came back in a different order |
| a port bound to `0.0.0.0` that used to be `127.0.0.1` — same port, wholly different exposure | a counter that went *backwards* (a reboot or driver reload, not negative errors) |
| a different program answering on the same port | |
| link speed, duplex, MTU or MAC changes; error counters and link flaps accumulated since the baseline | |
| hosts appearing or vanishing on the swept segment | |

Reachability is never drift — the same rule `narc diff` uses, and the same code,
so the two can't disagree.

Sweeping is opt-in and needs a CIDR: it sends packets, and on a production or OT
segment that isn't narc's call to make unasked. If the baseline has a sweep and
the current run doesn't, `drift` says so rather than reporting every host as
vanished.

| Command | Meaning |
|---|---|
| `narc baseline save [--name x] [--note ...] [--sweep CIDR] [--force]` | record the current posture |
| `narc baseline list` / `show [name]` / `rm <name>` | manage what's stored |
| `narc drift [--baseline x] [--sweep CIDR] [--no-sweep] [--json]` | compare now against it |

Exit status: `drift` returns **0** no drift · **1** drift found · **69** no
baseline to compare against. [`narc bundle`](#bundle--one-file-and-an-honest-list-of-what-it-doesnt-know)
includes the drift report automatically when a baseline exists, and names its
absence as a gap when it doesn't.

---

## `compare` — one works, one doesn't

The most effective move in real debugging, and narc couldn't do it until now.

```bash
narc compare line3-hmi-good line3-hmi-broken
```

```
narc · compare · good vs broken
  plant-hmi-3 (2026-08-01 19:11)  ·  plant-hmi-4 (2026-08-01 19:11)

 1  + listener  tcp 0.0.0.0:48222 (mystery.service)
      only on broken
      this service runs on the second machine and not the first — an extra
      install, or a difference in configuration
```

It compares two stored **baselines**. Collect the second one over SSH without
installing anything on the target:

```bash
narc baseline save --host ops@line3-hmi-b --name line3-hmi-broken
```

One round trip through the system `ssh`, so `~/.ssh/config` aliases and
`ProxyJump` bastions work. The remote side runs only `sh`, `cat` and `printf`,
and narc parses the result with the same collectors it uses locally. A remote
posture has listeners without an owning process or unit — pid and cgroup
attribution can't survive a file read — and narc records that limitation in the
baseline rather than letting you discover it later.

The important part is what it **suppresses**: two machines are supposed to have
different MAC addresses and different lifetime error counts. Reporting those
would bury the differences that actually explain why one works — a service
running on one and not the other, a link negotiated differently, a missing
interface. Those same differences are still reported by `drift`, where they mean
something.

Exit status: **0** identical · **1** differences · **69** a baseline is missing.

---

## `timeline` — what happened, and in what order

`narc log <CIDR>` answers "what happened on this network". `timeline` answers
the question you have *before* you know where to look:

```console
$ narc timeline
narc · timeline   6 events

2026-12-06
  23:40 · sweep     192.168.1.0/30
      0 hosts · first sweep stored, nothing to compare against
  23:40 ★ baseline  default
      3 interfaces, 21 listeners — known good
  23:37–23:39 · sweep     192.168.1.254
      3 sweeps, no change · 1 host
  23:36 · sweep     192.168.1.254
      1 host · first sweep stored, nothing to compare against
```

Every sweep of every network and every baseline, newest first, on one axis.
Each sweep says what changed since the sweep of the same network before it,
and a run of sweeps that changed nothing is folded into one line.

**What it can't show, and says so:** narc records no interface counters or
socket state over time — that needs a daemon, and narc deliberately isn't one.
A link flap only appears here if a sweep or baseline straddled it. Use
[`narc drift`](#baseline--drift--what-changed-since-it-worked) for the rest.

`--limit` (default 30) caps the events shown; `--json` for scripts.

---

## `ot` — ask a PLC what's wrong

"Port 502 is open" tells you nothing you didn't know. This tells you something:

```console
$ narc ot 10.4.0.10 --yes
narc · ot   3 exchanges, read-only

⚠ 10.4.0.10:502          modbus
    exception 0x0B — gateway target device failed to respond — the gateway is
    up, the device behind it is not
✓ 10.4.0.10:44818        ethernet-ip
    1756-EN2T/D
```

That first line is a diagnosis: the network is fine, the gateway is fine, and
the device *behind* the gateway is the problem. No general-purpose tool says it.

Protocols: **Modbus/TCP** (502), **EtherNet/IP** (44818), **OPC UA** (4840).

> ⚠️ **This sends data to plant equipment**, and it's the only narc command that
> does. The safeguards are the design, not a disclaimer:
>
> - **Read-only requests only** — Modbus *Read Device Identification*,
>   EtherNet/IP *ListIdentity*, OPC UA transport *HELLO*. Each is defined by its
>   own protocol as having no side effects. **There is no code path that writes
>   a coil, register, tag or variable**, and the request builders take no
>   arguments, so nothing you pass can become bytes on the wire. Both rules are
>   enforced by tests over the actual bytes, not by comments.
> - **One connection, one request, one reply, close.** A device with a
>   single-session limit gets its session straight back.
> - **`--yes` required**, paced between exchanges, and **`narc doctor` has no
>   path to it** — doctor takes no arguments and must stay safe to run blind.
> - A port narc has no read-only probe for is **refused**, never guessed at.
>
> Some PLCs still have small connection tables or firmware that faults on
> unexpected input, and a diagnostic tool that stops a production line has done
> more damage than the fault it was chasing. **narc has never been run against
> real industrial equipment.** If you don't know the devices tolerate this, ask
> the controls engineer before you run it, not after.

Try it against a stand-in first: [`docs/demo/fakeplc.py`](docs/demo/) speaks all
three protocols and can be told to answer with a fault, stay mute, or serve
something else entirely.

| Flag | Default | Meaning |
|---|---|---|
| `--yes` | — | required: you have authorisation to probe this equipment |
| `--ports` | every industrial protocol narc knows | which to speak to |
| `--pace` | 200ms | minimum gap between devices |
| `--timeout` | 2s | per-device budget |
| `--json` | off | machine-readable |

---

## `bundle` — one file, and an honest list of what it doesn't know

For the case narc was built for and can't finish alone: a site with no analyst on
hand and no way to reach one. The technician gets **one shot** at collection —
whatever isn't gathered now is gone until somebody drives back out.

```bash
narc bundle
```

```
✓ narc-bundle-fedora-20260801-115801.tar.gz (4 KB)
  4 collectors, 1 finding, 4 things narc could not determine
  open summary.md first: tar xzf narc-bundle-....tar.gz && ${PAGER:-less} narc-bundle/summary.md
```

The archive holds `summary.md` (read first), `manifest.json`, and the full JSON
from every collector — `doctor`, `nic`, `conns`, `caps`.

**The point isn't the archive, it's the unknowns.** "narc did not look" and "narc
looked and found nothing" read identically in an ordinary report, and that
ambiguity is what wastes the *second* site visit. So `summary.md` puts them
before the findings, and each one carries the command that would answer it:

```markdown
## What narc could not determine

Each line is a fact narc did **not** establish. None of these mean
"healthy"; they mean "unmeasured".

- **sockets owned by other users' processes** — narc ran unprivileged, so
  /proc/<pid>/fd was unreadable for other users
  - to answer it next time: `sudo narc bundle`
- **subnet inventory** — narc bundle does not sweep the network — a sweep sends
  packets, which is not always acceptable on a production or OT segment without
  asking first
  - to answer it next time: `narc subnet <CIDR> --json`
```

The summary is written to be read cold by a person **or a model**, with the
evidence beside every conclusion so a reader can disagree — narc is confident
about what it measured and only inferring what it means.

**Redaction is on by default**, and keeps what diagnoses while removing what
identifies:

| Kept | Masked |
|---|---|
| private, CGNAT and link-local addresses (they describe the fault and identify nothing outside the site) | public IPv4 → `35.190.x.x`, public IPv6 → `2001:db8:x` |
| internal hostnames | the device half of every MAC — the OUI stays, because the vendor is diagnostic |
| subnet masks, which are not addresses | — |

Credentials are stripped **either way**: `--no-redact` is a decision about site
identifiability, never about secrets. The manifest records exactly how much was
masked, so an analyst knows what they're missing and can ask for a re-run rather
than guess.

| Flag | Default | Meaning |
|---|---|---|
| `-o` | `narc-bundle-<host>-<ts>.tar.gz` | output file; `-` for stdout |
| `--no-redact` | off | addresses and MACs verbatim (credentials still stripped) |
| `--timeout` | 30s | whole-run budget |

Exit status: **0** written clean · **1** written with gaps · **69** could not write.
That the bundle never sweeps the network is listed in it but is not a gap, so a
bundle from root on a host with a baseline exits 0.

---

## `log` / `diff` — what changed, and when

narc has recorded every sweep since the first release. These make that history
addressable instead of a badge in a header.

```console
$ narc log 192.168.1.0/24
narc · log · 192.168.1.0/24   3 sweeps stored

2026-07-30 23:47:12 (26s ago)  3 hosts  no change
2026-07-30 23:46:58 (40s ago)  3 hosts  +3 new  ·  -1 gone
2026-07-29 09:15:00 (1d ago)   1 host   · oldest stored sweep, nothing to compare against
```

```console
$ narc diff 192.168.1.0/24 2026-07-29 latest
+2 new  ·  ~1 changed

+ NEW      192.168.1.169
+ NEW      192.168.1.171
~ CHANGED  192.168.1.254

~ 192.168.1.254
    + ports opened: 443,445
    MAC changed: aa:bb:cc:dd:ee:ff → 00:00:5e:00:53:01
    hostname changed: "oldname" → "router.lan"
```

A sweep is named by any of:

| Selector | Means |
|---|---|
| `latest`, `now` | the most recent sweep |
| `prev`, `previous` | the one before that |
| `<n>` | n sweeps back (`0` is the newest) |
| `<duration>` | the newest sweep at least this old — `24h`, `168h` for a week |
| `<timestamp prefix>` | `2026-07-29`, `2026-07-30T10`, `20260730T101500` |

Both default to the network this host is on when no CIDR is given (they only
read what is stored). `narc diff` with no selectors compares the two most recent. Selectors are
ordered oldest → newest before diffing, so `NEW` and `GONE` always mean what they
say, and naming the same sweep twice is an error rather than a silent "no
changes". Both commands take `--json`; `narc log --full` lists every changed host
inline, and `--limit` (default 20) caps how many sweeps `log` shows.

Retention still applies — see [What narc stores](#what-narc-stores-and-how-to-get-rid-of-it).

---

## `subnet` — live sweep dashboard

```bash
narc subnet 192.168.1.0/24
```

Live grid, populated in seconds:

```
narc · subnet 192.168.1.0/24   done 9 hosts in 4.4s  ·  +1 new  -1 gone  ~1 changed

  IP              HOSTNAME               SRC   MAC               VENDOR           RTT      PORTS                  FLAGS
● 192.168.1.1     gw.lan                 dns   a4:2b:8c:00:53:01 Netgear          812µs    53,80,443              gateway multi-ip
● 192.168.1.10    DC01                   nb    00:15:5d:00:53:10 Microsoft        431µs    445,3389,53            NEW
● 192.168.1.20    db-prod.corp.lan       dns   00:15:5d:00:53:20 Microsoft        604µs    1433,3389
● 192.168.1.21    macbook.local          mdns  5a:1e:94:00:53:21 randomized       41µs     5432,22                this host
● 192.168.1.50    esxi-01.corp.lan       dns   00:50:56:00:53:50 VMware           1.12ms   443,22
● 192.168.1.77    Host-014.lan           ptr?  b8:27:eb:00:53:77 Raspberry Pi     2.31ms   22,80                  CHANGED
● 192.168.1.99    —                      —     —                 —                —        8080                   no-icmp
✗ 192.168.1.30    old-nas.corp.lan       dns   —                 —                —        —                      GONE
● 192.168.1.200   BRW00005E005314        nb    3c:2a:f4:00:53:14 Brother          917µs    80,443,515
```

Reading it:

| Cue | Meaning |
|---|---|
| `●` green | alive, answered ICMP |
| `●` yellow | alive on TCP only (didn't answer ping) |
| `✗` red | was here last sweep, gone now |
| **`SRC` = `nb`** | name from **NetBIOS** (the host's own Windows/SMB name) — trustworthy |
| **`SRC` = `mdns`** | name from **mDNS** (`*.local`, Macs/Linux/IoT) — trustworthy |
| **`SRC` = `dns`** | PTR that **forward-confirmed** back to this IP — real |
| **`SRC` = `ptr?`** | PTR that did **not** confirm (name dimmed) — often a router-fabricated `Host-NNN`; don't trust it |
| `this host` / `gateway` | the machine narc runs on, and its default gateway (`"role"` in `--json`: `self`, `gateway`) |
| `no-icmp` | responds on a port but not to ping → host firewall / filtered |
| `multi-ip` | one MAC answering for several IPs → gateway / proxy-ARP (or a duplicate) |
| `NEW` / `GONE` / `CHANGED` | diff vs. the previous sweep of this exact CIDR |
| **`VENDOR`** | who made the network card, from IEEE's registry (embedded; nothing is looked up online). **`randomized`** is a phone or laptop using a private MAC, so there is no maker to name. On a narrow terminal VENDOR is kept and MAC dropped |

### How long a sweep takes

A sweep is dominated by `--timeout` and how many addresses **don't answer**, because a
silent address costs the full timeout while a live one answers in milliseconds:

```
per address   ≈ max(ICMP, TCP ports)   both capped at --timeout, run concurrently
              + name resolution        alive hosts only; NetBIOS ∥ mDNS ∥ PTR
wall clock    ≈ addresses ÷ -c  ×  per-address cost
```

Measured on this machine, a full `/24` (254 addresses, all unanswered, default 10 ports,
`-c 50`, `--timeout 700ms`): **4.4 s**. A `/24` that's mostly *live* is faster, not slower —
live hosts answer immediately instead of waiting out the timeout.

To go faster, cut the work rather than the timeout: fewer `--ports`, higher `-c`. Dropping
`--timeout` below ~300 ms starts producing false negatives on real networks.

> **Why the `SRC` column exists:** consumer/ISP routers invent fake reverse-DNS
> names like `Host-002` for every DHCP lease. narc queries NetBIOS and mDNS *first*
> to get the machine's real name, and forward-confirms any PTR — so a fabricated
> name shows as `ptr?` instead of masquerading as a hostname. Use `--resolver 8.8.8.8`
> to do PTR against a DNS you trust, or `--no-resolve` to skip naming entirely.

---

## Examples by scenario

**"I just plugged into a strange switch — what's on this wire?"**
```bash
narc subnet 10.10.0.0/24
```

**"Did anything appear or vanish since I was last here?"**
Just run it again — every sweep is diffed against the last one for that CIDR.
```bash
narc subnet 10.10.0.0/24      # second run shows NEW / GONE / CHANGED
```

**"Is the database actually listening, and who else has 1433/5432/3306 open?"**
```bash
narc subnet 10.20.0.0/24 --ports 1433,3306,5432,1521
```

**"Sweep a /22 fast, I only care about web + SSH."**
```bash
narc subnet 10.0.0.0/22 --ports 22,80,443 -c 200 --timeout 400ms
```

**"This segment blocks ICMP — find live hosts by TCP only."**
```bash
narc subnet 172.16.5.0/24 --no-ping --ports 22,135,445,3389
```
Hosts that answer here but not to ping get the `no-icmp` flag — exactly the
firewalled boxes you're usually hunting.

**"Check a single host quickly."**
```bash
narc subnet 10.0.0.5
```

**"Feed it to jq / a ticket / another tool."**
```bash
narc subnet 10.0.0.0/24 --no-ping --json | jq -r '.[] | "\(.ip)\t\(.open_ports)"'
```

**"Watch a pool while I reboot a switch."**
Run it, then hit `r` to re-sweep after each change; the diff line shows what
came back and what's still missing.

---

### Industrial networks

narc knows the OT protocols, so a plant network stops rendering its most
important devices as anonymous port numbers: **Modbus/TCP**, **S7comm**,
**EtherNet/IP**, **OPC UA**, **DNP3**, **BACnet/IP**, **PROFINET**, **OMRON
FINS**, **Mitsubishi MELSEC**, **Niagara Fox**, **HART-IP**.

Naming them isn't enough on its own — the default sweep probes ten IT ports and
none of these, so a cell full of PLCs reports "nothing listening". Ask for the
industrial set explicitly:

```bash
narc subnet 10.4.0.0/24 --ports ot            # industrial only
narc subnet 10.4.0.0/24 --ports default,ot    # both
```

> ⚠️ **Before pointing this at live plant equipment.** Some PLCs and field
> devices have small connection tables, and a few fault or drop existing
> sessions when an unexpected connection arrives. narc completes a TCP handshake
> and closes it — **it sends no protocol payload** — but that is still a
> connection to something that may be running a process. The industrial set is
> **opt-in per run** and is deliberately never part of the default sweep or of
> `narc doctor`, which is enforced by a test rather than by good intentions. If
> you aren't sure the devices tolerate it, ask the controls engineer first.

---

## `subnet` flags

| Flag | Default | Meaning |
|---|---|---|
| `--ports` | common set¹ | comma-separated TCP ports to probe |
| `-c` | 50 | max concurrent hosts |
| `--timeout` | 700ms | per-probe timeout (lower = faster, more false-negatives) |
| `--no-ping` | off | skip ICMP entirely, TCP-only liveness |
| `--resolver` | system | DNS server for PTR lookups, e.g. `8.8.8.8` (bypass a lying router) |
| `--no-resolve` | off | skip hostname resolution (NetBIOS/mDNS/DNS) entirely |
| `--json` | off | print JSON to stdout instead of the TUI (writes no snapshot unless `--snapshot`) |
| `--snapshot` | off | with `--json`: record the sweep, so scheduled runs build history for `log` / `diff` |
| `--deadline` | none | with `--json`: give up after this long and print what was found |
| `--max-hosts` | 65536 | refuse a prefix covering more than this many addresses |
| `--no-snapshot` | off | don't record this sweep to disk — you still get the diff |

¹ default ports: `22, 80, 443, 445, 3389, 3306, 5432, 1433, 8080, 23`

> **`--json` always prints an array, and says when it's short.** Ctrl-C (or SIGTERM) cancels
> the sweep rather than killing narc, so you get the hosts found so far instead of nothing —
> exit **130**. `--deadline` does the same on a timer — exit **124**, the GNU `timeout`
> convention. A clean sweep is exit 0, and an empty one is `[]`, never `null`, so `jq length`
> works without a special case.

> `--max-hosts` is a fat-finger guard. `10.0.0.0/8` is 16.7M addresses and `::/64` is 2⁶⁴;
> narc computes the size from the prefix and refuses instantly rather than allocating.
> Raise it if you genuinely mean it — but note a sweep that large won't finish usefully at
> these timeouts.

## Keys (TUI)

| Key | Action |
|---|---|
| `q` / `ctrl+c` | quit |
| `r` | rescan (re-diffs against the snapshot) |
| `s` | cycle sort: ip → rtt → ports |
| `/` | filter by IP / hostname / MAC (enter or esc to apply) |
| `↑` `↓` / `k` `j` | move selection |
| `w` | live ping-heatmap of every alive host (`esc`/`w` back, `q` quit) |
| `enter` | drill into the selected host — see below |

### Host detail (`enter` on a row)

Service/version ID on its already-open ports (nmap `-sV`, or a banner-grab
fallback if nmap isn't installed), a TLS cert check on every open port (expiry,
self-signed), a live latency sparkline, and a plain-English diff against the
last snapshot (ports opened/closed, MAC/hostname change).

```
narc · host 10.0.0.5   done 2.1s

IP       10.0.0.5              MAC   aa:bb:cc:dd:ee:ff
Hostname db01                   ICMP  yes  0.42ms

LATENCY (last 120s)
  ▂▂▁▂▂▃▂▁▂▂▂▂▂▂▁▂▂▂▂▂▂▂▂▂▂▂▂▁▂▂▂▂▂▂▂▂▂  loss 0%  now 0.41ms

SERVICES  (nmap -sV)
  PORT   PROTO  STATE  SERVICE  PRODUCT   VERSION
  22     tcp    open   ssh      OpenSSH   9.6p1
  5432   tcp    open   postgresql PostgreSQL DB  16.3

TLS CERTIFICATES
  PORT   SUBJECT        ISSUER          EXPIRES      DAYS
  443    db01.internal  R3 (Let's Enc)  2026-09-01   58

OS FINGERPRINT
  press 'o' to fingerprint (needs root, nmap -O, ~10-30s)

CHANGES
  + ports opened: 5432

q quit   esc/enter back   r refresh   o os-fingerprint
```

OS fingerprinting is opt-in (`o`) rather than automatic — it's slow (nmap `-O`,
up to ~30s) and needs root; it's not worth paying for on every drill-down.
TLS cert checking has no nmap dependency at all (native Go `crypto/tls`), so it
still works if nmap isn't installed — only the SERVICES table falls back to a
plain banner grab in that case.

---

## `db` — database health one-shot

The highest-value command in a production incident: connect to a running engine,
read its system views, and surface the things that actually cause outages — idle-in-transaction
sessions, long-running queries, lock/blocking chains, orphaned 2PC prepared
transactions, and replication lag — as one report with a red-flag summary.
**Read-only:** narc inspects, it never kills a session or cancels a query.

Engines: **Postgres** (`pg`), **MySQL/MariaDB** (`mysql`), **MSSQL/SQL Server** (`mssql`).
Oracle is stubbed. The connection string is driver-native; MySQL also accepts a
bare DSN and MSSQL an ADO `key=value` string.

### Giving narc the connection string

**Don't put it in the command line.** Anything in `argv` is readable by every user
on the host via `ps aux`, and your shell saves it to history. narc reads the DSN
from, in order of preference:

```bash
export NARC_DSN='postgres://user:pass@host:5432/db?sslmode=require'
narc db pg                                  # 1. $NARC_DSN

narc db pg --dsn-file ~/.narc/prod.dsn      # 2. a file (chmod 600)
read -rs DSN && printf %s "$DSN" | narc db pg --dsn-file -   # 2b. stdin, no echo

narc db pg 'postgres://…'                   # 3. argv — supported, but warns
```

narc masks the password in every message it prints, including errors that come
back from the driver with the DSN embedded.

**Use `sslmode=require`** (or stronger) against anything you don't own end to end.
`sslmode=disable` sends your credentials in plaintext; it's fine for a local
container and nowhere else.

**What narc does to the session it opens.** It's pointed at databases that are
already in trouble, so it bounds itself at the server rather than by good
intentions: `application_name=narc` (so you can see it in `pg_stat_activity`),
`statement_timeout=5s`, `lock_timeout=2s`, and — on Postgres —
`default_transaction_read_only=on`, so the server itself refuses any write.

**Give narc's user the right to look.** Both servers answer a user without monitoring
rights with fewer rows, not with an error. narc then says `no verdict`, lists what it
could not check and prints the grant for it:

```sql
GRANT pg_monitor TO narc;                                 -- PostgreSQL
GRANT PROCESS ON *.* TO 'narc'@'%';                       -- MySQL, all three
GRANT SELECT, EXECUTE ON sys.* TO 'narc'@'%';
GRANT SELECT ON performance_schema.* TO 'narc'@'%';
```

**Examples by scenario**

**"The app is hanging — who's blocking whom right now?"**
```bash
narc db pg     # with $NARC_DSN set
```
The `blocking chains` section shows `blocker → blocked` with both queries. A session
counts as blocked once it has waited a second for its lock, the point where PostgreSQL
itself gets suspicious (`deadlock_timeout`). Shorter waits are how a busy database works:
they are counted, not reported as a fault.

**"Watch it live while I hunt the culprit."**
```bash
narc db mysql 'mysql://root:pass@db:3306/app' --watch
```

**"Only care about transactions idle longer than 10s; feed the raw data to jq."**
```bash
narc db pg "$DSN" --idle-txn 10s --json | jq '.sessions[] | select(.flags)'
```

**"Show every session, not just the flagged ones."**
```bash
narc db pg "$DSN" --all
```

### `db` flags

| Flag | Default | Meaning |
|---|---|---|
| `--json` | off | print JSON instead of a table |
| `--dsn-file` | — | read the connection string from a file (`-` for stdin) |
| `--all` | off | show every session, not just flagged ones — with `--watch`, opens the panel on that view |
| `--watch` / `-w` | off | live auto-refreshing TUI panel |
| `--interval` | 2s | refresh interval in `--watch` mode |
| `--timeout` | 10s | connect + collect timeout |
| `--idle-txn` | 60s | flag idle-in-transaction older than this |
| `--long-query` | 60s | flag queries running longer than this |
| `--repl-lag` | 30s | flag replication lag worse than this |

Exit status: **0** no red flags · **1** worth knowing · **2** sessions are blocked
right now, or the database refused the connection · **69** no verdict: the server hides
the other sessions from this user, and nothing narc could see was wrong.

---

## `conns` — socket / connection inspector

The OS-level companion to `db`: the stuck sockets you have to kill or recreate.
`narc conns` reads the host's connection table, attributes each socket to its
**owning process**, and flags the pathological states. **Read-only** — narc
prints the exact remediation command; it never kills a socket or restarts a
service.

```bash
narc conns
```

```
fedora  47 sockets  22:44:05

⚠ close-wait pileup: python3(224382) in narcleak.service ×12

PROCESS                     PIDS       SOCKETS  STATES                        TOP PEER          FLAGGED
python3 [narcleak.service]  224382     12       CLOSE_WAIT 12                 127.0.0.1 (12)    12
…                                                                                               (the other apps on the host)
(no owner)                  —          18       FIN_WAIT2 12 · TIME_WAIT 6    127.0.0.1 (12)

12 flagged sockets:

PROTO  LOCAL            REMOTE           STATE       PID     PROCESS  RXQ  TXQ  FLAGS
tcp    127.0.0.1:44989  127.0.0.1:58984  CLOSE_WAIT  224382  python3  1    0    close-wait
tcp    127.0.0.1:44989  127.0.0.1:58972  CLOSE_WAIT  224382  python3  1    0    close-wait
...

processes under pressure:
  python3(224382)  12 sockets  [close-wait-pileup]
    → app is not close()ing sockets — restart it: systemctl --user restart narcleak.service   (or: kill 224382)

narc conns --all lists every socket · --watch is the live panel
```

One row per **app**, not per process: a browser's twenty pids are one line, and
the unit is in brackets. Flagged sockets are listed underneath; `--all` lists every
socket, `--flagged` only the flagged ones.

Anomaly flags: **CLOSE_WAIT pileup** (app leaking sockets), **TIME_WAIT / ephemeral-port
pressure** (port exhaustion), **SYN_SENT storm** (path to a peer broken — or, when the peer is this host, a
local listener whose accept queue is full, which narc names instead of blaming the network) / **SYN_RECV
storm** (accept-backlog stall or SYN flood), **socket-hog** fd pressure, and
**half-open connections to a dead peer** — each with a copy-pasteable `→`
remediation line.

That last one is the socket anomaly no other tool reports. A peer that vanished
leaves this side `ESTABLISHED` indefinitely; `ss` and your application both show
it healthy while it holds a pool slot. narc reads the kernel's own
retransmit/backoff state out of `tcp_info` and says so. It will not fire on an
idle pooled connection — see [the discriminator](examples.md#the-half-open-connection-nothing-else-reports).

**Who owns a socket.** narc answers this two ways, and they fail independently:

- **The unit**, from the socket's cgroup, via netlink. Works **unprivileged, for every
  process on the box** — an ordinary user gets `systemd-resolved.service` and `cups.service`
  for root-owned sockets. This is what the `→` line names, and it is why `python3(40799)` is
  reported as `python3(40799) in narcleak.service`: a bare `python3` is useless on a host
  running six of them.
- **The pid**, by matching socket inodes against `/proc/<pid>/fd`. Run as **root** to
  attribute sockets owned by other users' processes; own processes resolve unprivileged.
  Only the processes in the sockets' own cgroups are read, and owners are remembered
  between `--watch` refreshes, so a box with 200,000 open fds costs milliseconds, not
  most of a second.

narc will only print `systemctl restart` for a unit it can safely name. A `.scope` isn't
restartable (systemd adopted the process rather than starting it), and `user@1000.service`
is the session manager — naming it would tell you to log the user out to fix one leaking
app. In those cases the line falls back to `kill <pid>` and says what the owner is.

Unit attribution needs the host's cgroup tree, so **it is empty inside a container**: the
cgroup namespace hides the host hierarchy the socket ids refer to. Everything else works
normally there.

**Examples by scenario**

**"A service is leaking sockets — who, and how do I fix it?"**
```bash
narc conns --flagged        # just the anomalies + the remediation lines
```

**"Watch the CLOSE_WAIT count while I restart the app."**
```bash
narc conns --watch
```

**"Include listeners and UDP too."**
```bash
narc conns --listen --udp
```

**"Feed the socket table to jq / a ticket."**
```bash
narc conns --json | jq '.pressure'
```

### `conns` flags

| Flag | Default | Meaning |
|---|---|---|
| `--json` | off | print JSON instead of a table |
| `--flagged` | off | show only sockets narc flagged as anomalous — with `--watch`, opens the panel on that view |
| `--watch` / `-w` | off | live auto-refreshing TUI panel |
| `--interval` | 2s | refresh interval in `--watch` mode |
| `--listen` | off | include `LISTEN` sockets |
| `--udp` | off | include UDP sockets |
| `--timeout` | 5s | collect timeout |
| `--close-wait` | 10 | flag a process with ≥ this many `CLOSE_WAIT` sockets (socket leak) |
| `--time-wait` | 2000 | flag ≥ this many total `TIME_WAIT` sockets (ephemeral-port pressure) |
| `--syn-sent` | 20 | flag a process with ≥ this many `SYN_SENT` sockets (path to the peer broken) |
| `--syn-recv` | 100 | flag ≥ this many total `SYN_RECV` sockets (accept backlog stall or SYN flood) |
| `--socket-hog` | 200 | flag a process holding ≥ this many sockets (fd / connection-pool leak) |

All six thresholds are a count to flag *at or above*, so the minimum is 1 — `0`
would flag every process and narc says so rather than producing a report where
everything is an anomaly.

Exit status: **0** no red flags · **1** worth knowing · **2** broken now: a process
leaking sockets, connections that can't be made, or three or more half-open to one peer.
The same reading as `doctor`.

`--json` and `--watch` are mutually exclusive and narc errors rather than
quietly picking one: the panel is interactive, so there is nothing to pipe.

> **Backends:** netlink `sock_diag` with `/proc/net/*` as a verified fallback.
> `conns` is local-only; the agentless SSH path exists today for
> `baseline save --host` and extending it to `conns` is on the roadmap.

## Keys (`--watch` panels)

Both `db --watch` and `conns --watch` share the same keys:

| Key | Action |
|---|---|
| `q` / `ctrl+c` | quit |
| `a` | toggle flagged-only ↔ all |
| `p` | pause / resume refreshing |
| `r` | refresh now |
| `↑` `↓` / `k` `j` | scroll |

---

## How a sweep works

For every address in the CIDR, concurrently: ICMP echo (latency), TCP connect to
the port set, and name resolution (NetBIOS, mDNS, forward-confirmed PTR). After
the sweep it reads the kernel neighbour (ARP) table — which your own probes just
populated — to attach a **MAC** to each host for free, names the maker from an
embedded copy of IEEE's OUI registry, then computes anomaly flags.

Every sweep is written to `~/.local/share/narc/snapshots/` (a timestamped file
plus a `-latest` pointer per CIDR), so the next run can tell you **what changed
since you were last here** — frequently the actual answer.

```
~/.local/share/narc/snapshots/
  10.10.0.0_24-20260627T181550.json
  10.10.0.0_24-latest.json
```

A host is reported `CHANGED` when its **identity or exposure** moved: a port
opened or closed, or the MAC or hostname is genuinely different. An *absent*
MAC or hostname is never a change — both come from opportunistic sources (the
ARP cache ages out, a NetBIOS probe times out), so "not seen this sweep" says
nothing about the host. ICMP going quiet is shown in the host detail view but
doesn't count as `CHANGED`, or a host that drops one ping under load would flip
back and forth every sweep and drown the signal.

### What narc stores, and how to get rid of it

These files contain **hostnames and MAC addresses of the network that was
swept**. If you carry narc between customer sites, that matters.

```bash
narc snapshots                      # what's stored, how old, how much space
narc snapshots --json               # the same, for a script (narc.snapshots/1)
narc snapshots path                 # where (honours $XDG_DATA_HOME)
narc snapshots prune --dry-run      # what retention would remove
narc snapshots prune --keep 5       # tighter than the default
narc snapshots prune --older-than 720h
narc snapshots purge --cidr 10.10.0.0/24 --yes   # one network, gone
narc snapshots purge --yes          # everything, including the latest pointers
```

- **Retention is automatic**: every sweep keeps the newest 20 snapshots *per
  CIDR* and deletes the rest. Sweeping one network never ages out another's.
- **Files are written `0600`**, and the directory `0700`.
- **`narc subnet --no-snapshot`** runs without recording anything. You still get
  the diff against the previous snapshot — only the write is suppressed.
- **`narc subnet --json` writes no snapshot** unless you add `--snapshot` (for a
  scheduled run that should build history), so by default it leaves no trace.
- `purge` also deletes the `-latest` pointers, so the next sweep of those
  networks has nothing to diff against and reports every host as `NEW`. That's
  why it insists on `--yes`.

**Baselines are the second thing narc keeps**, and `narc snapshots purge` does
*not* touch them — deliberately, because a baseline is a named reference point
someone chose to record, and silently deleting how a plant looked at
commissioning would defeat the whole purpose. They live beside the snapshots and
hold the same kind of data (hostnames, MACs, open ports), plus this host's own
listening ports:

```bash
narc baseline list          # what's stored, and where
narc baseline path          # the directory, to copy a baseline in or out
narc baseline rm <name>     # delete one
```

Unlike snapshots there is **no automatic retention** on baselines. If you carry
narc between customer sites, that is the file to remember.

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
[`docs/demo/`](docs/demo/), and those scripts say so themselves.
