# `why` — which layer broke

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

## What each layer rules in or out

The walk is ordered, and the *first* broken layer is the culprit — everything
after it is a symptom, so narc marks those `not reached` rather than piling on.

| Layer | Answers |
|---|---|
| `DNS` | does the name resolve, and to what — including when it resolves to several addresses |
| `L3` | is the host reachable at all — and does the path silently eat large packets ([MTU blackhole](path.md#the-mtu-blackhole)): a warning when only pings vanish, the fault when large TCP packets are seen to be lost too. When they do arrive from there, that direction is fine |
| `L4` | is the port open, **refused**, or **filtered** — three different teams |
| `TLS` | is there a certificate, and is it about to end your week |
| `APP` | is something actually answering, or is the listener wedged behind an open socket — and for HTTP, one timed `GET`: status, redirect, and where the time went. A server that fails `HEAD` and serves `GET` is a warning that shows both, and so is one that gives a `GET` no answer. Silence on a port narc knows how to ask (web, TLS, PostgreSQL, Redis) is a warning; elsewhere it is "not checked" |
| `DEP` | if the target is a database narc has credentials for: is *it* the problem |
| `SELF` | what this host holds toward that peer — the far end can be healthy while you leak sockets at it |

Two distinctions do most of the work:

- **Refused vs. filtered.** A refusal proves the host is up and nothing is
  listening — that's the service. Silence with the host answering pings is a
  firewall, or a service so stuck that its queue is full. narc says which of the two
  answers it got.
- **A completed TCP handshake proves L3**, whatever ICMP did. A host that filters
  pings but serves traffic is healthy, and narc reports it that way instead of
  calling the network broken.

And the rule inherited from `doctor`: **if narc couldn't send ICMP, it says so
rather than guessing.** An unanswered probe from a tool that was never able to
ask is not evidence of anything.

A name gets 8 s. If the lookup takes longer than 4 s, narc also asks each DNS server
of this host directly, with `doctor`'s test question (`narc-probe.invalid.`). Only
when none of them answers is DNS the culprit; otherwise the lookup is reported as
not finished, with the silent servers named, and the exit status is 69.

## "It's slow"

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

## Without a port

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

## Folding in the database

Set `$NARC_DSN` (or `--dsn-file`) and the `DEP` row becomes the target
database's own health, in the same verdict as the network layers. This is where
`db` earns its place inside one binary — no tool that knows only one of those
layers can say "the network is fine, the database is blocked".

narc **refuses to use a DSN pointing somewhere other than the target**, and says
so, rather than reporting another server's health as this one's. A DSN aimed at
exactly the target host and port also tells narc the engine, which is how a
database on a non-standard port (pgbouncer on 6432, a forwarded 55432) still
gets a `DEP` row.

## When it comes and goes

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
`_PREVIOUS_EXIT` set and the new report on stdin, the same
document `--json` prints. Nothing from the
report is put into the command line. A hook is killed after a minute (or the
interval, if longer). Interrupted, the watch exits with the last answer's status.

A database login that is refused is not tried again on the next walk, since that is how
accounts get locked. Start the watch again once the login is fixed.

## `why` flags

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
`doctor`, so both work from cron and CI. **69** means that narc could not tell:
it has no way to send ICMP and no port answered, or `--timeout` ended the walk
before it had an answer.

```bash
narc why db-prod:5432 --json | jq -r '.culprit'   # DEP
```
