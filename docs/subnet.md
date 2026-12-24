# `subnet` — live sweep dashboard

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

## How long a sweep takes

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
> sessions when an unexpected connection arrives. On an industrial port narc
> completes a TCP handshake and closes it, **with no payload**, but that is still a
> connection to something that may be running a process. The sweep also pings every
> address and asks each host that answers for its name, over NetBIOS (UDP 137) and
> mDNS (UDP 5353). `--no-ping --no-resolve` leaves only the TCP connections. The industrial set is
> **opt-in per run** and is deliberately never part of the default sweep or of
> `narc doctor`, which is enforced by a test rather than by good intentions. If
> you aren't sure the devices tolerate it, ask the controls engineer first.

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
