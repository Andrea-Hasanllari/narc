# `doctor` — start here

One command, no arguments. narc works out where this machine sits (interface,
subnet, default route, resolvers), runs every cheap check concurrently under one
deadline, and gives you a ranked verdict.

```bash
narc doctor
```

What it checks: **socket anomalies** (CLOSE_WAIT leaks, port exhaustion, SYN
storms, half-open peers, with the owning process), the **physical links**
([`nic`](nic.md)), **address conflicts**
([`conflicts`](conflicts.md)), **default-route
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
| conntrack | `nf_conntrack_count` against `_max` | "conntrack table is 97% full (63570 of 65536)" |
| Wi-Fi | nl80211: signal, negotiated rate, retries over the second | "Wi-Fi signal on wlan0 is very weak (−81 dBm)" |
| routes | the kernel's own choice of egress per family, and the main table | "IPv4 goes through wg0 (wireguard), but IPv6 leaves by wlan0 — around it" |
| captive portal | one plain-HTTP request to `cp.cloudflare.com/generate_204` | "you are behind a login page — the network redirects web requests to login.hotel.example" |
| clock | the kernel's sync flag (`adjtimex`), and that answer's `Date` | "the clock is 10 minutes behind" |

Counters are judged on what changed while narc watched, never on since-boot
totals. A gateway that ignores ping while traffic flows through it is reported as
exactly that, not as down. A network that is meant to be offline (a lab, an OT
cell) gets a warning, not a critical, and a host configured for a proxy gets a
note. Outside your network doctor contacts Cloudflare (a connection to
1.1.1.1, and the portal request) and Google (a connection to 8.8.8.8), and their
IPv6 addresses when this host has an IPv6 route. Inside it: the gateway, your DNS
servers, and the database in `$NARC_DSN` if that is set.

Severity means something specific, because a tool that cries wolf gets uninstalled:

| | meaning |
|---|---|
| `CRITICAL` | broken **now**, and the remedy applies now |
| `WARNING` | degraded, or will break soon — act today |
| `NOTE` | changed, or narc couldn't look |

**Every finding carries a `→` fix line.** That's enforced in the code: a finding
can't be constructed without a remedy.

## In scripts and cron

```bash
narc doctor --json | jq '.findings[] | select(.severity=="critical")'
```

Exit status: **0** clean · **1** warnings · **2** critical.

```bash
narc doctor --quiet || notify-send "narc found problems on $(hostname)"
```

## Folding the database in

Set `$NARC_DSN` and database health joins the same verdict as the network and
socket layers — the cross-layer correlation is the reason these live in one binary:

```console
$ NARC_DSN="$PROD_DSN" narc doctor
✓ 1 DNS resolver answering · postgres db01:5432 healthy — no blocking, no idle
  transactions · 16 sockets, no leaks, port pressure or half-open peers
  gateway 192.168.1.254 reachable, 2.8ms
```

## `doctor` flags

| Flag | Default | Meaning |
|---|---|---|
| `--json` | off | machine-readable report; severities are stable names |
| `--timeout` | 15s | whole-run budget |
| `--quiet` | off | findings only — omit the passed-check summary |
