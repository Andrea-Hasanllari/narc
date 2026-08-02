# narc by example

Organised by **what just happened to you**, not by what the commands are called.
Find your situation, run the command, read the `→` line.

Every transcript below is real output captured from a running narc — some
against staged faults from [`docs/demo/`](docs/demo/), which is how you can
reproduce them yourself.

**One rule that applies everywhere:** narc diagnoses, you remediate. It prints
the exact command to fix things and never runs it for you. The single exception
is [`narc ot`](#the-plc-is-not-answering), which sends read-only identification
requests to industrial devices and requires `--yes`.

---

## Contents

**By situation**
- [Something is wrong and I don't know what](#something-is-wrong-and-i-dont-know-what)
- [I know what's broken but not *why*](#i-know-whats-broken-but-not-why)
- [It's intermittent and nothing correlates](#its-intermittent-and-nothing-correlates)
- [It worked yesterday](#it-worked-yesterday)
- [This machine works, that one doesn't](#this-machine-works-that-one-doesnt)
- [The app is leaking connections](#the-app-is-leaking-connections)
- [The database is the suspect](#the-database-is-the-suspect)
- [I can reach it, but it hangs](#i-can-reach-it-but-it-hangs)
- [What's actually on this network?](#whats-actually-on-this-network)
- [I want to watch a subnet and know what changed](#i-want-to-watch-a-subnet-and-know-what-changed)
- [The PLC is not answering](#the-plc-is-not-answering)
- [I'm stuck and the expert is 200km away](#im-stuck-and-the-expert-is-200km-away)

**By role**
- [Field engineer arriving at a site](#field-engineer-arriving-at-a-site)
- [Sysadmin on one server](#sysadmin-on-one-server)
- [Controls / plant technician](#controls--plant-technician)
- [Scripting, cron and CI](#scripting-cron-and-ci)

**Reference**
- [Which command do I want?](#which-command-do-i-want)
- [Exit codes](#exit-codes)
- [What narc will not do](#what-narc-will-not-do)

---

## Something is wrong and I don't know what

**Start here. Always.** One command, no arguments, ranked verdict.

```bash
sudo narc doctor
```

```
narc · doctor · fedora · 192.168.1.0/24 · via wlp3s0   1s

⚠ 1 critical  ·  1 note

 1  CRITICAL  python3(40799) is leaking sockets — 15 in CLOSE_WAIT
      → app is not close()ing sockets — restart it: systemctl --user restart narcleak.service   (or: kill 40799)
 2  NOTE      service-version unavailable — host detail falls back to a banner grab
      → install nmap for service/version detection (TLS checks work without it)

✓ 1 DNS resolver(s) answering · gateway 192.168.1.254 reachable, 3.9ms
  3 link(s) with no physical-layer errors · 1 local TLS certificate(s) valid for 30+ days
```

It works out where this machine sits, then checks sockets, the physical layer,
address conflicts, the default route, DNS, local TLS expiry, and its own
capabilities — concurrently, under one deadline.

Three things worth knowing:

- **The `✓` line matters as much as the findings.** "narc looked at these and
  they're fine" is what lets you stop suspecting them.
- **A `NOTE` about narc's own capabilities is not noise.** It means narc
  *couldn't look* at something — never treat a gap as health.
- **Severity is deliberate.** `CRITICAL` means broken now and the remedy applies
  now. A tool that cries wolf gets uninstalled.

Run it without root and it still works — you lose raw-socket ICMP and other
users' process attribution. `narc caps` tells you exactly what you're missing.

---

## I know what's broken but not *why*

You can name the thing that's failing. `why` walks every layer between here and
there and names the one that broke.

```bash
narc why db-prod.corp.lan:5432
```

```
DNS  db-prod.corp.lan                    ✓ 10.0.0.5
L3   reachability                        ✓ 0.8ms, 0% loss
L4   tcp/5432                            ✓ open, 1.2ms handshake
TLS  —                                   · not TLS
APP  PostgreSQL DB 16.3                  ✓ accepting connections
DEP  postgres @ db-prod.corp.lan         ✗ 4 blocking edges (3 sessions waiting)

✗ verdict: the network is fine and db-prod.corp.lan:5432 is accepting connections.
           the database is blocked: pid 4021 is holding up 3 sessions.
```

**It blames the *first* broken layer and stops.** Everything after it reads `not
reached`, because a dead route must not also be reported as a database problem.
Most of an incident is spent ruling out layers that turn out to be fine; this is
that, in one command.

`SELF` is judged last — it's what *this* host is doing to that peer, and it isn't
downstream of anything.

---

## It's intermittent and nothing correlates

Connections work, then don't, then do. Every layer tests fine. This is the
hardest class of fault and narc has two commands for it.

### First: is it physical?

```bash
narc nic
```

```
 1  ✗ CRITICAL  veth0 link flapped 2 time(s) during a 3s observation
      the link went down and up while narc watched, which means it is doing so
      continuously. Every flap resets the switch's MAC table entry and drops
      every session through it.
      evidence: carrier_changes +2 in 3s (4 since boot), carrier now true
      → check veth0's cable and both connectors for damage or vibration, then the
        transceiver, then the switch port. If it correlates with machinery
        starting, treat it as an EMI or bonding problem, not a network one
```

`narc why` walks DNS → L3 → L4 → TLS → APP → DEP — but its *first* layer is DNS.
**Everything below the IP stack is invisible to every other command.** A crushed
cable, a corroded connector, or a port that negotiated half-duplex reports as
healthy everywhere else, and narc then blames something upstream.

What it catches: CRC/frame errors (bad cable, bad connector, EMI), duplex
mismatch (works idle, collapses under load), host-side drops (ring buffer or CPU
— a *different* fix), link flap, and a link that was working and isn't.

Longer window for a slower fault: `narc nic --interval 30s`.

### Then: is two devices fighting over an address?

```bash
narc conflicts
```

```
 1  ✗ CRITICAL  10.9.9.50 is claimed by 2 different devices
      traffic goes to whichever replied last. It is the classic result of
      configuring a replacement device from a photograph of the old one.
      evidence: MACs 52:54:00:aa:00:01 and 52:54:00:bb:00:02 on veth0, within 3s
      → find both devices and change one: `ip neigh show 10.9.9.50` here, then
        the switch's MAC-address table to get the port for each
```

Also finds: something answering for *your* address, and devices on your wire
using addresses from another network (someone's netmask is wrong).

It reads the ARP cache and **sends nothing**. If the cache is empty there's
nothing to check and narc says so — run `narc subnet <CIDR>` first to populate it.

It deliberately does *not* alarm on VRRP/HSRP failover (that's the redundancy
working), on a DHCP lease that moved slowly, or on a router doing proxy ARP.

---

## It worked yesterday

The most useful question in a static network. narc can only answer it if you
recorded a known-good state — so do that first, on a good day:

```bash
narc baseline save --note "line 3 HMI, commissioned"
narc baseline save --sweep 10.4.0.0/24        # also inventory the segment
```

Then, when something's wrong:

```bash
narc drift
```

```
narc · drift · default   taken 34 day(s) ago
  line 3 HMI, commissioned

 1  + listener  tcp 0.0.0.0:48222 (mystery.service)
      not listening at baseline
      something is accepting connections that wasn't when this machine was
      signed off — new software, a re-imaged device, or something nobody approved
 2  ↑ link      eth0
      4210 damaged frames since the baseline (34 day(s) ago)
      a cable, connector or transceiver has been degrading, not failing suddenly
```

That second finding is one **no other command can produce**: `narc nic` compares
two samples seconds apart, so a cable that's been slowly failing for months looks
perfectly healthy to it. Against a baseline it's obvious.

**Take the baseline the day the line is signed off and working.** A baseline
captured during an outage records the outage.

### What else changed, and when

```bash
narc timeline          # every sweep and baseline, one axis, newest first
narc log 10.4.0.0/24   # just this network's sweep history
narc diff 10.4.0.0/24  # full difference between two stored sweeps
```

narc records no counter history over time — that needs a daemon and narc
deliberately isn't one. `timeline` says so itself.

---

## This machine works, that one doesn't

The most effective move in real debugging.

```bash
# on each machine:
narc baseline save --name line3-hmi-good      # ... and on the other, --name line3-hmi-broken
# copy one file into the directory `narc baseline list` prints, then:
narc compare line3-hmi-good line3-hmi-broken
```

```
 1  + listener  tcp 0.0.0.0:48222 (mystery.service)
      only on line3-hmi-broken
      this service runs on the second machine and not the first — an extra
      install, or a difference in configuration
```

The important part is what it **suppresses**: two machines are *supposed* to have
different MACs and different lifetime error counts. Reporting those would bury
the difference that actually explains the fault.

### Collecting the other machine over SSH

You don't have to walk to the second box. narc can read it agentlessly:

```bash
narc baseline save --host ops@line3-hmi-b --name line3-hmi-broken
narc compare line3-hmi-good line3-hmi-broken
```

One SSH round trip, nothing installed on the target — the remote side runs `sh`
with `cat` and `printf`, and narc parses the files with the *same* collectors it
uses locally. It goes through the system `ssh`, so your `~/.ssh/config` aliases,
`ProxyJump` bastions and agent all keep working. Pass anything else through with
`--ssh-args`-style options via your ssh config.

**What a remote posture loses, and says so:** listeners come back without an
owning process or systemd unit. Pid attribution needs `/proc/<pid>/fd` and unit
attribution needs netlink, and neither survives a file read. narc records that
in the baseline itself so it travels with the data:

```
✓ baseline line3-hmi-broken  (from ops@line3-hmi-b)
  3 interface(s), 15 listener(s)
  not captured: listeners have no owning process or systemd unit: pid attribution
  needs /proc/<pid>/fd and unit attribution needs netlink, neither of which
  survives an SSH file read
```

`--sweep` is refused with `--host`, and deliberately: the sweep would run from
*your* machine and inventory *your* network, then attach it to the remote host's
baseline — a wrong answer rather than a missing one.

---

## The app is leaking connections

```bash
sudo narc conns
```

```
processes under pressure:
  python3(40799)  12 sockets  [close-wait-pileup]
    → app is not close()ing sockets — restart it: systemctl --user restart narcleak.service   (or: kill 40799)
```

narc names the **owning systemd unit**, not just the process. `python3` is
useless on a box running six of them; `python3(40799) in narcleak.service` is
actionable.

Two independent attribution paths, and they fail independently:

- **The unit**, from the socket's cgroup — works **unprivileged, for every
  process on the box**. An ordinary user gets `systemd-resolved.service` for
  root-owned sockets.
- **The pid**, from `/proc/<pid>/fd` — needs root for *other users'* processes.

Flags it raises: CLOSE_WAIT pileup (app not closing sockets), TIME_WAIT /
ephemeral-port exhaustion, SYN_SENT storm (path to a peer broken), SYN_RECV storm
(accept-backlog stall or flood), socket-hog fd pressure, and **half-open
connections to a dead peer**.

### The half-open connection nothing else reports

A peer that disappears — powered off, firewall state dropped, NAT entry expired —
leaves this side `ESTABLISHED` **forever**. `ss` shows it healthy. Your
application shows it healthy. It holds a connection-pool slot until the kernel
gives up, which can be fifteen minutes or never.

```
✗ CRITICAL  3 connection(s) to 10.0.0.9 are half-open — ESTABLISHED here, no answer there
      they look healthy to the application and to ss, and hold a connection-pool
      slot until the kernel gives up — which can be 15 minutes or never
      → the peer stopped answering with data in flight. Restart the client
        holding them, or shorten detection: SO_KEEPALIVE, or
        net.ipv4.tcp_keepalive_time
```

The kernel knew all along — it had been retransmitting the same segment with
exponential backoff and getting nothing. narc reads that out of `tcp_info`.

**Why this doesn't fire on your connection pool.** An idle connection looks
identical from the outside: silent for a long time. Here are both, staged for
real, 25 seconds of silence each:

| | `unacked` | `retransmits` | `last_ack` | narc says |
|---|---|---|---|---|
| idle pooled connection | 0 | 0 | 24994 ms | *nothing* |
| genuinely dead peer | 10 | 6 | 25011 ms | `dead-peer` |

A connection with **nothing in flight was never asked anything**, so the peer's
silence proves nothing about it. narc needs unacknowledged data *and* repeated
retransmits *and* prolonged silence before it will call a peer dead. Reproduce
both with [`docs/demo/deadpeer.sh`](docs/demo/).

A peer whose *application* has stopped reading (rather than vanished) is a
separate `zero-window` flag with a different fix — the far side is stuck, not the
network.

Live panel: `sudo narc conns --watch`. Only flagged sockets: `--flagged`.

---

## The database is the suspect

```bash
export NARC_DSN='postgres://user:pass@host:5432/db?sslmode=require'
narc db pg                        # reads $NARC_DSN — or mysql / mssql
narc db pg --dsn-file ~/.pgpass-narc
narc doctor                       # folds DB health into the whole verdict
```

Read-only, pure SQL on system views: open/idle transactions, blocking chains,
orphaned prepared transactions, replication lag.

**Note there's no connection string on those command lines.** A DSN in argv is
visible to every user on the box via `ps aux` and lands in your shell history —
narc prints a warning if you pass one anyway. Use `$NARC_DSN`, or `--dsn-file`
(`-` reads stdin, for piping from a secret store).

The reason this lives in the same binary as the network tooling: cross-layer
correlation. "The network is fine and the database is blocked" is one sentence
from one command.

---

## I can reach it, but it hangs

The handshake completes and then nothing. Classic **PMTU blackhole**: a link with
a smaller MTU whose ICMP "fragmentation needed" is filtered, so full-size
segments vanish silently while every other layer reports perfect health.

```bash
narc path db-prod.corp.lan
```

```
  1   _gateway (192.168.1.254)  4.1ms
  2   198.51.100.38  5.01ms
  ...
  7 ✓ one.one.one.one (1.1.1.1)  14.6ms

✓ MTU   carries the full 1500-byte interface MTU
```

No root needed — it uses Linux's unprivileged ICMP socket.

narc distinguishes a *signalled* smaller MTU (normal: tunnels, PPPoE) from
silent loss. Only the silent kind is a blackhole; calling the other one a fault
would fire across a large fraction of the internet.

It also reports whether your resolvers agree about where the target lives —
disagreement explains "it works from my machine".

---

## What's actually on this network?

```bash
sudo narc subnet 10.4.0.0/24
```

Live grid: who's up, RTT, MAC, hostname, open ports, and a `NEW`/`GONE`/`CHANGED`
badge against the last sweep. Press `enter` on a row for host detail —
service/version, TLS expiry, per-host diff.

`CHANGED` means **identity or exposure** — ports, MAC, hostname. Not
reachability: a host dropping one ping under load would otherwise flip it every
sweep.

```bash
narc subnet 10.4.0.0/24 --json | jq '.[] | select(.open_ports | length > 0)'
```

`--json` never writes a snapshot, so it leaves no trace on disk.

---

## I want to watch a subnet and know what changed

Which hosts went away, which are new, which stayed but changed identity.

**Interactively** — `narc subnet 10.4.0.0/24`, then press `r` to re-sweep. Every
row is badged `NEW` / `GONE` / `CHANGED` against the previous sweep, and each
sweep is recorded automatically.

**On a schedule**, headless. `--json` doesn't record by default (it's the piping
path, and a pipeline shouldn't accumulate other people's hostnames and MACs on
disk by surprise), so opt in with `--snapshot`:

```bash
# in cron, every 10 minutes
narc subnet 10.4.0.0/24 --json --snapshot > /var/log/narc/sweep-$(date +%s).json

# then alert on any change
narc diff 10.4.0.0/24 --json | jq -e '.new == 0 and .gone == 0'   || narc diff 10.4.0.0/24 | mail -s "subnet changed on $(hostname)" ops@
```

Afterwards, the history is addressable:

```console
$ narc log 10.4.0.0/29
narc · log · 10.4.0.0/29   2 sweeps stored

2026-08-02 01:43:15 (4s ago)  2 hosts  +1 new  ·  -1 gone
2026-08-02 01:43:09 (9s ago)  2 hosts  · oldest stored sweep, nothing to compare against

$ narc diff 10.4.0.0/29
+1 new  ·  -1 gone

- GONE     10.9.9.2
+ NEW      10.9.9.5
```

`narc diff --json` gives you `{new, gone, changed, deltas[]}` to branch on.

**Three things worth knowing:**

- **`CHANGED` means identity or exposure** — ports, MAC, hostname. Never
  reachability, or a host dropping one ping under load would flip it every
  sweep. A host that stops answering is `GONE`, which is a different fact.
- **A partial sweep is never recorded.** If a run is interrupted or hits
  `--deadline`, narc prints what it found and refuses to store it — otherwise
  the *next* run would report the missing hosts as `NEW` and invent a change
  that never happened.
- **narc is not a monitoring system**, deliberately. There's no daemon and no
  polling loop; you drive the schedule with cron or a timer, and narc's job is
  to make each run's difference obvious. Retention is 20 sweeps per CIDR.

For "what changed since this network was *known good*" rather than "since last
time", use [`baseline` / `drift`](#it-worked-yesterday) instead.

---

## The PLC is not answering

"Port 502 is open" tells you nothing. This tells you something:

```bash
narc ot 10.4.0.10 --yes
```

```
⚠ 10.4.0.10:502          modbus
    exception 0x0B — gateway target device failed to respond — the gateway is
    up, the device behind it is not
```

That's a diagnosis: the network is fine, the gateway is fine, and the device
*behind* the gateway is the problem.

Protocols: Modbus/TCP (502), EtherNet/IP (44818), OPC UA (4840).

> ⚠️ **This is the only narc command that sends data to plant equipment.**
> Everything it sends is a read-only identification request defined by its own
> protocol as having no side effects; it opens one connection, sends one request,
> reads one reply and closes; and **there is no code path that writes a coil,
> register, tag or variable.** `narc doctor` has no path to it, and it requires
> `--yes`.
>
> Some PLCs still have small connection tables or firmware that faults on
> unexpected input. **narc has never been run against real industrial
> equipment.** If you don't know the devices tolerate it, ask the controls
> engineer *before* you run it.

Practise against a stand-in first — [`docs/demo/fakeplc.py`](docs/demo/) speaks
all three protocols and can be told to answer with a fault, stay mute, or serve
something else entirely.

To find the devices in the first place, ask for the industrial port set — it is
opt-in and never part of a default sweep:

```bash
narc subnet 10.4.0.0/24 --ports ot
```

---

## I'm stuck and the expert is 200km away

```bash
narc bundle
```

```
✓ narc-bundle-fedora-20260801-115801.tar.gz (4 KB)
  5 collector(s), 1 finding(s), 3 thing(s) narc could not determine
  open summary.md first: tar xzf narc-bundle-....tar.gz && $PAGER narc-bundle/summary.md
```

One emailable file: `summary.md` (read first), `manifest.json`, and full JSON from
every collector. Written to be read cold **by a person or a model**, with the
evidence beside every conclusion.

**The point isn't the archive, it's the unknowns.** "narc did not look" and "narc
looked and found nothing" read identically in an ordinary report, and that
ambiguity is what wastes the second site visit:

```markdown
## What narc could not determine
None of these mean "healthy"; they mean "unmeasured".

- **sockets owned by other users' processes** — narc ran unprivileged
  - to answer it next time: `sudo narc bundle`
- **subnet inventory** — bundle does not sweep: sending packets on a production
  or OT segment is not narc's call to make unasked
  - to answer it next time: `narc subnet <CIDR> --json`
```

**Redaction is on by default** and keeps what diagnoses while removing what
identifies the site: private addresses and internal hostnames survive, public
IPv4/IPv6 are masked, MACs keep their vendor half. Credentials are stripped
either way — `--no-redact` is a decision about site identifiability, never about
secrets.

If a baseline exists, the bundle carries the drift report too.

---

## Field engineer arriving at a site

```bash
narc caps                                  # what works here, and what doesn't
sudo narc doctor                           # the verdict
sudo narc subnet 10.4.0.0/24               # what's on the wire
narc baseline save --sweep 10.4.0.0/24 \
     --note "as found, $(date +%F)"        # so the next visit has a reference
```

Before you leave, if you fixed it:

```bash
narc baseline save --name known-good --force --note "after repair"
```

That one line is what makes the *next* callout an hour instead of a day.

---

## Sysadmin on one server

```bash
sudo narc doctor                 # start here
sudo narc conns --flagged        # who's leaking
narc nic                         # is the NIC or cable at fault
narc why some-dependency:5432    # which layer broke
narc drift                       # what changed since it was healthy
```

---

## Controls / plant technician

```bash
narc caps                                     # nothing here sends packets
narc nic                                      # cables, EMI, duplex — start here
narc conflicts                                # duplicate addresses
narc subnet 10.4.0.0/24 --ports ot            # find the PLCs  (opt-in probing)
narc ot 10.4.0.10 --yes                       # ask one what's wrong
narc bundle                                   # if you need to hand it off
```

`nic` and `conflicts` send nothing at all. `subnet --ports ot` completes TCP
handshakes; `ot` sends read-only protocol requests. Read the caution on both
before pointing them at a running line.

---

## Scripting, cron and CI

Everything takes `--json`, and exit codes are stable enough to branch on.

```bash
# alert only on critical
sudo narc doctor --quiet || notify-send "narc found problems on $(hostname)"

# just the critical findings
narc doctor --json | jq '.findings[] | select(.severity=="critical")'

# fail a pipeline on a physical-layer fault
narc nic --json > nic.json || [ $? -lt 2 ]

# nightly drift check
narc drift --json | jq -e '.changes | length == 0' || mail -s "drift on $(hostname)" ops@
```

`narc subnet --json` is the one with extra codes: **124** if `--deadline` was
reached, **130** if interrupted — and it prints the partial array either way, so
branch on the code rather than assuming all-or-nothing.

---

## Which command do I want?

| You have… | Use |
|---|---|
| no idea what's wrong | `doctor` |
| a specific failing destination | `why <host:port>` |
| "it's intermittent" | `nic`, then `conflicts` |
| "it worked yesterday" | `drift` (needs a baseline), `log`, `timeline` |
| two machines, one broken | `compare a b` |
| a slow or leaking app | `conns` |
| a suspect database | `db` or `NARC_DSN=… doctor` |
| a connection that hangs after connecting | `path` |
| an unknown network | `subnet` |
| an unresponsive PLC | `ot --yes` |
| nobody on site who can fix it | `bundle` |
| a working system and five spare minutes | `baseline save` |

---

## Exit codes

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `doctor` | clean | warnings | critical |
| `why` | healthy | degraded | broken |
| `path` | clean | worth knowing | path is broken |
| `nic` | clean | worth knowing | physical fault |
| `conflicts` | clean | worth knowing | address conflict |
| `drift` | no drift | drift found | no baseline |
| `compare` | identical | differences | baseline missing |
| `bundle` | written | written with gaps | could not write |
| `ot` | all answered | something didn't | nothing probed |

`subnet --json` adds **124** (deadline reached) and **130** (interrupted), with
partial output printed in both cases. Other commands use 0 for success and 1 for
an error.

---

## What narc will not do

- **Fix anything.** No kills, no RST injection, no service restarts. It prints
  the command; you run it.
- **Write to an industrial device.** Not a coil, register, tag or variable —
  enforced by tests over the actual request bytes, not by a comment.
- **Sweep a network you didn't name.** `doctor` and `bundle` never sweep;
  sending packets on a production or OT segment isn't narc's call to make
  unasked.
- **Probe industrial ports by default.** `--ports ot` and `narc ot --yes` are
  opt-in per run, and a test fails the build if an OT port ever enters the
  default set.
- **Run as a daemon**, poll, or keep a database. Its only on-disk state is sweep
  snapshots and baselines — see
  [What narc stores](README.md#what-narc-stores-and-how-to-get-rid-of-it).
- **Pretend it looked.** Anything narc couldn't check is reported as unchecked,
  with the reason and usually the command that would answer it.
