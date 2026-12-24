# narc lab — see it working

A scripted environment that stages the failures narc diagnoses, so you can watch
it find them.

Everything here is a **real** failure against real software: a real Postgres with
a real lock queue, real expired certificates, real sockets stuck in `CLOSE_WAIT`,
a real MTU blackhole in a real network namespace. Nothing is mocked — a
diagnostic tool demoed against mocks tells you nothing about whether it works.

Rootless throughout: containers via podman, everything else as your own user.

```bash
docs/demo/lab.sh up           # ~15s, mostly waiting for mysql
docs/demo/lab.sh scenarios    # the tour, with what each command should show
docs/demo/lab.sh down         # when you're done
```

`up` builds `./narc` first if it isn't there. That needs **no Go toolchain** —
`build.sh` re-runs itself in a `golang:1.26` container when `go` isn't on PATH.
To build it on its own: `./build.sh --dev`.

What `up` starts:

| | |
|---|---|
| `:55432` | Postgres 16, healthy until you run `lab.sh block` |
| `:55306` | MySQL 8.0 |
| `:9443` | TLS with a certificate that **expired 30 days ago** |
| `:9444` | TLS with a certificate **expiring in under 10 days** |
| `:9445` | TLS with a healthy certificate |

---

## The tour

### 1 · Triage this machine

```bash
narc doctor
```

No arguments. Ranked worst-first, every finding carrying a `→` fix. With the lab
up it should find the expired certificate on `:9443` and warn about `:9444`.

Exit status **0** clean · **1** warnings · **2** critical, so it works from cron:

```bash
narc doctor --quiet || notify-send "narc found problems on $(hostname)"
narc doctor --json | jq '.findings[] | select(.severity=="critical")'
```

### 2 · A healthy service, end to end

```bash
narc why 127.0.0.1:9445
```

Every layer ✓ and a verdict saying so. Ruling layers **out** is most of what an
incident actually costs.

### 3 · Nothing is listening — and why that's not "filtered"

```bash
narc why 127.0.0.1:9
```

`L4 ✗ nothing is listening`, but `L3 ✓` — a refusal *proves* the host is up.
That's the service's problem, not the network's.

### 4 · The port is filtered — a firewall, not the service

```bash
narc why 8.8.8.8:12345
```

Pings answer, the port never replies. A stopped service would have refused the
connection; something is swallowing it. Different team, and narc says which.

### 5 · The host isn't there

```bash
narc why 192.168.1.200:443     # an unused address on your LAN
```

`L3 ✗`, and narc walks the path to name the last hop that answered, so you get
*where* packets stop rather than a shrug.

### 6 · The name doesn't resolve

```bash
narc why nope.invalid:443
```

`DNS ✗`, and every later layer reads `not reached` — never a misleading ✓.

### 7 · TLS

```bash
narc why 127.0.0.1:9443      # expired 30 days ago     → ✗, exit 2
narc why 127.0.0.1:9444      # expires in 9 days       → ⚠, exit 1
```

Degraded and broken are different states, and narc keeps them different.

### 8 · The database is blocked *(the flagship)*

```bash
docs/demo/lab.sh block
NARC_DSN="$(docs/demo/lab.sh dsn)" narc why 127.0.0.1:55432
```

One session holds a row and sleeps; three more pile up behind it. Network fine,
port fine, application fine — and:

```
APP  PostgreSQL                          ✓ answering: PostgreSQL, no TLS
DEP  postgres @ 127.0.0.1                ✗ 4 blocking edges (3 sessions waiting)
        → pid 110 is the root — inspect it first, then SELECT pg_cancel_backend(110)

✗ verdict: the network is fine and 127.0.0.1:55432 is accepting connections. the database is blocked: pid 110 is holding up 3 sessions.
```

narc names the **root** of the lock graph, not the first edge it saw. Real
pile-ups serialise into a chain, so counting direct edges would report the root
as holding one session when it is holding the whole queue.

```bash
NARC_DSN="$(docs/demo/lab.sh dsn)" narc db pg --watch    # live; 'a' all, 'p' pause
```

### 8b · The blocker isn't a session you can kill

```bash
docs/demo/lab.sh avblock          # ~15s to stage: autovacuum has to start
narc db pg "$(docs/demo/lab.sh dsn)"
```

Same shape, different culprit. `pg_blocking_pids()` names *any* backend, but the
session list narc shows is `client backend` only — the ones a human can act on.
So when an **autovacuum worker** is holding the lock everyone is queued behind,
it has no row to join against:

```
  423 (autovacuum worker) blocks 430
    holder : autovacuum: VACUUM ANALYZE public.big
    waiter : BEGIN; LOCK TABLE big IN ACCESS EXCLUSIVE MODE; ...
```

That used to print `holder : -`, which reads as narc failing rather than as the
answer. It matters because **the remedy inverts**: you don't cancel an autovacuum
worker, you wait for it or tune autovacuum — and narc's usual
`pg_cancel_backend(pid)` advice was wrong for exactly the case that rendered
blank. Finding ⑱.

Two things make this stageable at all, both easy to lose if you edit the script:

- **Autovacuum yields.** A waiter signals it to cancel once `deadlock_timeout`
  expires, so it stops being the blocker roughly a second after it starts. The
  waiter sets `deadlock_timeout='90s'` to hold the window open rather than race it.
- **The vacuum has to still be running.** `autovacuum_vacuum_cost_limit=1` with a
  100 ms cost delay makes it crawl, so it's still there when narc looks.

### 9 · This host is leaking sockets at a healthy peer

```bash
docs/demo/lab.sh leak
narc why 127.0.0.1:<the port it prints>
```

Nothing at the far end is broken and `SELF ✗`: 30 sockets stuck in `CLOSE_WAIT` against
it. (`APP` reads `?`: the lab's peer speaks no protocol narc knows, and narc says so.) **No other single command tells you that** — it's the cross-layer
correlation the whole design is for.

### 10 · A socket leak on this machine

```bash
docs/demo/lab.sh hostleak
narc doctor                  # CRITICAL, names the pid, exit 2
narc conns --flagged         # the sockets themselves
narc conns --watch --flagged # live panel
```

### 11 · An MTU blackhole — the failure nothing else sees

```bash
docs/demo/mtuhole.sh ./narc path 10.99.1.2
docs/demo/mtuhole.sh ./narc why  10.99.1.2:8080
```

A link that silently drops large packets while its ICMP "fragmentation needed"
never gets back. The port opens, the handshake succeeds, and the connection hangs
the moment a full-size segment is needed — every other layer reports health.

narc measures where packets start vanishing and hands you the MSS clamp. Staged
in a private network namespace, no root: `A ──1500── R ──1500── B`, where R drops
everything over 1284 bytes, so the sending kernel genuinely doesn't know. `path` sees
only pings and warns (exit 1); `why` sees TCP stall too and calls it (exit 2).

### 12 · What's between here and there

```bash
narc path 8.8.8.8
narc path 8.8.8.8 --json | jq '.mtu'
```

Hops, the real path MTU, and whether your resolvers agree about where the target
is. Unprivileged — no root needed for any of it.

### 13 · The network, and what changed since last time

```bash
narc subnet 192.168.1.0/24          # live dashboard — enter = host detail, w = watch
narc log 192.168.1.0/24             # every stored sweep, and what changed at each
narc diff 192.168.1.0/24 24h latest # any two points in time
narc snapshots                      # what's on disk — hostnames and MACs
```

Sweeps are named by `latest`/`prev`, an index, a duration, or a timestamp prefix.

### 14 · Leave it watching

```bash
narc why 127.0.0.1:55432 --every 5s     # in one terminal: prints the walk once, then only changes
docs/demo/lab.sh block 30               # in another: the database blocks, then recovers
```

Two changes appear — `healthy → broken at DEP`, then back — each with the full
walk, and nothing in between. Add `--exec 'notify-send "$NARC_WHY_ANSWER"'` to be
told. Bare `narc` is the same idea for the whole host: the console's Doctor tab
re-checks every 30s and logs each finding as it appears and clears.

### 15 · What narc can and can't do here

```bash
narc caps
```

Every gap, why it exists, and what it costs you. In a diagnostic tool, absence
must never read as health.

---

## Cleaning up

```bash
docs/demo/lab.sh down          # containers + TLS servers + leak generators
narc snapshots purge --yes     # the sweep history, if you ran scenario 13
```

The generated certificates stay in `$TMPDIR/narc-lab/certs` so a later `up` is
instant; delete that directory to regenerate them.

## If something doesn't start

```bash
docs/demo/lab.sh status
```

MySQL is the slow one (~15s). Ports are 55432, 55306, 9443–9445; if any is
already in use, `lab.sh` says so and leaves the existing listener alone rather
than fighting it.
