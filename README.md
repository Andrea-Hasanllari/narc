# narc

**One command tells you what's broken on your network, and the exact command to fix it.**

*The tool that snitches on your network.*

![narc doctor finding a socket leak and printing the fix](docs/narc-doctor.gif)

<details>
<summary>the same thing as text</summary>

```console
$ narc doctor

narc · doctor · fedora · 192.168.1.0/24 · via wlp3s0   1s

⚠ 1 critical

 1  CRITICAL  python3(183) is leaking sockets — 15 in CLOSE_WAIT
      → app is not close()ing sockets — restart it: kill 183   (or: systemctl restart <svc>)

✓ 1 DNS resolver(s) answering · narc has every capability it needs
  gateway 192.168.1.254 reachable, 2.5ms · 2 local TLS certificate(s) valid for 30+ days
```

</details>

That recording is real output against a genuine socket leak — reproduce it with
[`docs/demo/record.sh`](docs/demo/).

No daemon, no database, no install — one static Go binary you carry on a USB stick.
Every finding comes with a fix, and **narc never runs it for you**: it diagnoses,
you remediate.

**Platform: Linux (amd64 / arm64).** By decision, not omission — narc's depth comes
from Linux kernel surface (socket→PID attribution, netlink, the remediation catalog)
that has no portable equivalent. Rationale and the full port surface:
[PORTING.md](PORTING.md).

See [ROADMAP.md](ROADMAP.md) for the design and milestones, and
[analysis.md](analysis.md) for the current known-issues list and ordered plan.

---

## Install / build

```bash
go build -o narc .   # local binary
./build.sh           # static release builds → dist/ (linux amd64 + arm64, SHA256SUMS)
```

No Go toolchain? Build in a container instead — nothing to install:

```bash
podman run --rm --userns=keep-id -v "$PWD":/src:z -w /src \
  docker.io/library/golang:1.26 ./build.sh
```

(`--userns=keep-id` keeps `dist/` owned by you rather than by container root.)

Drop the binary anywhere on `PATH` (e.g. `sudo cp narc /usr/local/bin/`).

Run as **root** for ICMP/ARP (raw sockets). You only need root on the machine
running narc — never on the targets.

Without root, narc uses the kernel's unprivileged ICMP socket instead, which works
wherever `net.ipv4.ping_group_range` includes your group (the default on most modern
distros) — so RTT and loss are still real. Where it isn't permitted, ICMP simply
reports nothing and liveness falls back to TCP; `narc caps` tells you which you got.

```bash
narc caps        # what's available on this host, and what each gap costs you
```

Run this first if a column looks empty. The two most common gaps aren't about the
OS at all: **not running as root** (no raw-socket ICMP, so far fewer hosts appear)
and **nmap not installed** (service detection falls back to a banner grab).

---

## `doctor` — start here

One command, no arguments. narc works out where this machine sits (interface,
subnet, default route, resolvers), runs every cheap check concurrently under one
deadline, and gives you a ranked verdict.

```bash
sudo narc doctor
```

What it checks: **socket anomalies** (CLOSE_WAIT leaks, port exhaustion, SYN
storms, with the owning process), **default-route reachability**, **DNS resolvers**,
**TLS certificate expiry on this host's own listeners**, **database health** if
`$NARC_DSN` is set, and **narc's own capabilities** — so a gap in what narc could
see never reads as health.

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
sudo narc doctor --quiet || notify-send "narc found problems on $(hostname)"
```

### Folding the database in

Set `$NARC_DSN` and database health joins the same verdict as the network and
socket layers — the cross-layer correlation is the reason these live in one binary:

```console
$ NARC_DSN="$PROD_DSN" narc doctor
✓ 1 DNS resolver answering · postgres db01:5432 healthy — no blocking, no idle
  transactions · 16 sockets, no leaks or port pressure · gateway reachable, 2.8ms
```

### `doctor` flags

| Flag | Default | Meaning |
|---|---|---|
| `--json` | off | machine-readable report; severities are stable names |
| `--timeout` | 15s | whole-run budget |
| `--quiet` | off | findings only — omit the passed-check summary |

---

## `subnet` — live sweep dashboard

```bash
sudo narc subnet 192.168.1.0/24
```

Live grid, populated in seconds:

```
narc · subnet 192.168.1.0/24   done 9 hosts in 4.4s   ·  +1 new  -1 gone  ~1 changed

     IP              HOSTNAME               SRC   MAC               RTT      PORTS                  FLAGS
 ●   192.168.1.1     gw.lan                 dns   a4:2b:8c:00:53:01 0.8ms    53,80,443              multi-ip
 ●   192.168.1.10    DC01                   nb    00:15:5d:00:53:10 0.4ms    445,3389,53            NEW
 ●   192.168.1.20    db-prod.corp.lan       dns   00:15:5d:00:53:20 0.6ms    1433,3389
 ●   192.168.1.21    macbook.local          mdns  00:15:5d:00:53:21 0.7ms    5432,22
 ●   192.168.1.50    esxi-01.corp.lan       dns   e4:3d:1a:00:53:50 1.1ms    443,22
 ●   192.168.1.77    Host-014.lan           ptr?  b8:27:eb:00:53:77 2.3ms    22,80                  CHANGED
 ●   192.168.1.99    —                      —     —                 -        8080                   no-icmp
 ✗   192.168.1.30    old-nas.corp.lan       dns   —                 -        -                      GONE
 ●   192.168.1.200   BRW00005E005314        nb    3c:2a:f4:00:53:14 0.9ms    80,443,515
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
| `no-icmp` | responds on a port but not to ping → host firewall / filtered |
| `multi-ip` | one MAC answering for several IPs → gateway / proxy-ARP (or a duplicate) |
| `NEW` / `GONE` / `CHANGED` | diff vs. the previous sweep of this exact CIDR |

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
sudo narc subnet 10.10.0.0/24
```

**"Did anything appear or vanish since I was last here?"**
Just run it again — every sweep is diffed against the last one for that CIDR.
```bash
sudo narc subnet 10.10.0.0/24      # second run shows NEW / GONE / CHANGED
```

**"Is the database actually listening, and who else has 1433/5432/3306 open?"**
```bash
sudo narc subnet 10.20.0.0/24 --ports 1433,3306,5432,1521
```

**"Sweep a /22 fast, I only care about web + SSH."**
```bash
sudo narc subnet 10.0.0.0/22 --ports 22,80,443 -c 200 --timeout 400ms
```

**"This segment blocks ICMP — find live hosts by TCP only."**
```bash
sudo narc subnet 172.16.5.0/24 --no-ping --ports 22,135,445,3389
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

## `subnet` flags

| Flag | Default | Meaning |
|---|---|---|
| `--ports` | common set¹ | comma-separated TCP ports to probe |
| `-c` | 50 | max concurrent hosts |
| `--timeout` | 700ms | per-probe timeout (lower = faster, more false-negatives) |
| `--no-ping` | off | skip ICMP entirely, TCP-only liveness |
| `--resolver` | system | DNS server for PTR lookups, e.g. `8.8.8.8` (bypass a lying router) |
| `--no-resolve` | off | skip hostname resolution (NetBIOS/mDNS/DNS) entirely |
| `--json` | off | print JSON to stdout instead of the TUI |
| `--max-hosts` | 65536 | refuse a prefix covering more than this many addresses |

¹ default ports: `22, 80, 443, 445, 3389, 3306, 5432, 1433, 8080, 23`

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

**Examples by scenario**

**"The app is hanging — who's blocking whom right now?"**
```bash
narc db pg     # with $NARC_DSN set
```
The `blocking chains` section shows `blocker → blocked` with both queries.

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
| `--all` | off | show every session, not just flagged ones |
| `--watch` / `-w` | off | live auto-refreshing TUI panel |
| `--interval` | 2s | refresh interval in `--watch` mode |
| `--timeout` | 10s | connect + collect timeout |
| `--idle-txn` | 60s | flag idle-in-transaction older than this |
| `--long-query` | 60s | flag queries running longer than this |
| `--repl-lag` | 30s | flag replication lag worse than this |

---

## `conns` — socket / connection inspector

The OS-level companion to `db`: the stuck sockets you have to kill or recreate.
`narc conns` reads the host's connection table, attributes each socket to its
**owning process**, and flags the pathological states. **Read-only** — narc
prints the exact remediation command; it never kills a socket or restarts a
service.

```bash
sudo narc conns
```

```
PC-EXAMPLE  34 sockets  09:31:49

⚠ close-wait pileup: python3(5000) ×12

PROTO  LOCAL              REMOTE             STATE        PID   PROCESS  RXQ  TXQ  FLAGS
tcp    127.0.0.1:33157    127.0.0.1:35318    CLOSE_WAIT   5000  python3  2    0    close-wait
tcp    127.0.0.1:33157    127.0.0.1:35338    CLOSE_WAIT   5000  python3  2    0    close-wait
...

processes under pressure:
  python3(5000)  12 sockets  [close-wait-pileup]
    → app is not close()ing sockets — restart it: kill 5000   (or: systemctl restart <svc>)
```

Anomaly flags: **CLOSE_WAIT pileup** (app leaking sockets), **TIME_WAIT / ephemeral-port
pressure** (port exhaustion), **SYN_SENT storm** (path to a peer broken) / **SYN_RECV
storm** (accept-backlog stall or SYN flood), and **socket-hog** fd pressure — each
with a copy-pasteable `→` remediation line. Run as **root** to attribute sockets
owned by other users' processes (own processes resolve unprivileged).

**Examples by scenario**

**"A service is leaking sockets — who, and how do I fix it?"**
```bash
sudo narc conns --flagged        # just the anomalies + the remediation lines
```

**"Watch the CLOSE_WAIT count while I restart the app."**
```bash
sudo narc conns --watch
```

**"Include listeners and UDP too."**
```bash
sudo narc conns --listen --udp
```

**"Feed the socket table to jq / a ticket."**
```bash
sudo narc conns --json | jq '.pressure'
```

### `conns` flags

| Flag | Default | Meaning |
|---|---|---|
| `--json` | off | print JSON instead of a table |
| `--flagged` | off | show only sockets narc flagged as anomalous |
| `--watch` / `-w` | off | live auto-refreshing TUI panel |
| `--interval` | 2s | refresh interval in `--watch` mode |
| `--listen` | off | include `LISTEN` sockets |
| `--udp` | off | include UDP sockets |
| `--timeout` | 5s | collect timeout |
| `--close-wait` | 10 | flag a process with ≥ this many `CLOSE_WAIT` sockets |
| `--time-wait` | 2000 | flag ≥ this many total `TIME_WAIT` sockets |

> **Backends:** local native Linux (`/proc/net/*`) today. Agentless SSH/WinRM
> remote and an SNMP fallback are on the roadmap.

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

## How it works

For every address in the CIDR, concurrently: ICMP echo (latency), TCP connect to
the port set, and reverse DNS. After the sweep it reads the kernel neighbor
(ARP) table — which your own probes just populated — to attach a **MAC** to each
host for free, then computes anomaly flags.

Every sweep is written to `~/.local/share/narc/snapshots/` (a timestamped file
plus a `-latest` pointer per CIDR), so the next run can tell you **what changed
since you were last here** — frequently the actual answer.

```
~/.local/share/narc/snapshots/
  10.10.0.0_24-20260627T181550.json
  10.10.0.0_24-latest.json
```

---

## Roadmap (short version)

M1 subnet dashboard ✅ · M2 DB health (open/idle txns, blocking chains, orphan
rollbacks/2PC, replication lag) — Postgres/MySQL/MSSQL ✅, table + `--json` + live
`--watch` panel · M2.5 `conns` socket inspector ✅ (local Linux; SSH/WinRM/SNMP
remote to come) · M3 host detail ✅ (service/version ID, TLS cert expiry, OS
fingerprint, latency sparkline, per-host diff) · M4 path/reachability · M5 L2
topology (SNMP/LLDP, switch-port mapping). Full detail in [ROADMAP.md](ROADMAP.md).
