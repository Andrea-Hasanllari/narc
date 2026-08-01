# resume-from-here

Handoff notes for picking narc back up cold. Everything here is either
**environment knowledge that isn't discoverable from the code**, or a **decision
already made that shouldn't be relitigated**. Substance lives elsewhere — see the
doc map below.

Last session: **2026-08-01**. 11 commits on `main`, no remote, no tags.

---

## 1. Where things stand

The June/July draft (`subnet`, `db`, `conns`, host detail) was reviewed end to
end, then hardened over one session. What changed:

- **`narc doctor` exists** and is now the product's front door — one command, no
  args, ranked verdict, a fix line on every finding.
- **Linux is the declared target**, enforced by build-tagged file pairs and two CI
  lints, not just stated in a doc.
- **14 of 19 review findings fixed** (①–⑭), each verified against real state
  rather than reasoned about. **Every P0 and P1 is closed.**
- **`narc snapshots`** exists: the on-disk history is now bounded, listable and
  purgeable, and the lifecycle is written down.
- **`narc why <host[:port]>` shipped** — the Phase 3 moat feature. Walks
  DNS → L3 → L4 → TLS → APP → DEP plus SELF, and ends in one sentence naming the
  layer that broke.
- **Phase 3 is complete.** `narc path` (hops, MTU blackhole, resolver
  disagreement — all unprivileged) and `narc log` / `narc diff` (the snapshot
  history, addressable) shipped. **All five staged-failure acceptance cases now
  pass**, blackhole included.
- **Phase 0 acceptance met**: a stranger can clone, build, test, and knows the
  licence (MIT).
- **Demo GIF recorded** and reproducible.
- **The wire parsers are tested and fuzzed** (2026-07-31), which found and fixed
  three new findings ⑳–㉒ — including a **P0 remote hang**: any host on the
  subnet being scanned could wedge the whole sweep with a 20-byte mDNS reply.
  `analysis.md` §2.5. **Every P0 and P1 is closed again.**
- **§5's P2 tail is done** (2026-07-31): ⑯⑰⑱⑲ resolved, ⑮ bounded but still
  open. **⑮ is the only open finding in the whole review.**
- **Phase 4 has started** (2026-08-01). The socket table now comes from netlink
  `sock_diag`, with `/proc/net/*` kept as a verified fallback, and the remedy
  line **names the actual systemd unit** instead of `<svc>`. Read the correction
  below before planning anything on top of it: **the plan's premise for ⑮ was
  wrong.**

Not published anywhere yet — that's deliberate (§4).

## 2. Doc map — read in this order

| File | What it's for | When you need it |
|---|---|---|
| `analysis.md` | The review: 19 numbered findings, what's fixed and how, plus the phased plan | **Start here.** The finding numbers ①–⑲ are the shared vocabulary for this project; use them. |
| `ROADMAP.md` | Milestones + a deliberately detailed changelog | For *why* something is the way it is |
| `PORTING.md` | The platform boundary and its rules | Before touching anything OS-specific |
| `docs/demo/README.md` | How the GIF is recorded and the four non-obvious flags | Before re-recording |
| `git log` | Commit messages carry the reasoning, not just the what | When `analysis.md` is too summarised |

Don't re-read the whole source; `analysis.md` already indexes it by `file:line`.

## 3. Environment — the part that wastes time if you don't know it

**There is no Go toolchain on this machine.** The docs' old `~/.local/go` path is
from a different (WSL2) box. Everything runs in podman. This is not a problem to
fix; it works fine.

```bash
# Persist the module/build cache somewhere stable or every run re-downloads.
CACHE=~/.cache/narc-go; mkdir -p "$CACHE"/{mod,build}

go() {  # drop-in: `go build ./...`, `go test ./...`, etc.
  podman run --rm --userns=keep-id \
    -v "$PWD":/src:z -v "$CACHE":/cache:z -w /src \
    -e HOME=/tmp -e GOFLAGS=-mod=mod \
    -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod \
    docker.io/library/golang:1.26 go "$@"
}
```

`-e HOME=/tmp` matters: without it Go writes telemetry into the project tree, and
it got staged on the first `git add` (now covered by `.gitignore`).

### The full gate, exactly as CI runs it

```bash
gofmt -l .                  # must be empty
go vet ./...
go build ./...
go test -race ./...
GOOS=darwin go build ./...  # boundary lint: catches a facility with no stub
GOOS=windows go build ./...
grep -rn '"/proc' --include='*.go' . | grep -vE '_linux(_test)?\.go:'   # must be empty
```

The last two are load-bearing, not ceremony — see `PORTING.md` rule 2. The `/proc`
grep matches `"/proc` (a string literal) rather than bare `/proc`, so prose in
comments doesn't trip it. It has caught two real problems already.

### Test databases

```bash
podman run -d --rm --name narc-pg -e POSTGRES_PASSWORD='s3cr3t!' \
  -e POSTGRES_USER=narc -e POSTGRES_DB=narc -p 55432:5432 docker.io/library/postgres:16
podman run -d --rm --name narc-my -e MYSQL_ROOT_PASSWORD='r00t!pw' \
  -e MYSQL_DATABASE=narc -p 55306:3306 docker.io/library/mysql:8.0

export NARC_DSN='postgres://narc:s3cr3t!@127.0.0.1:55432/narc?sslmode=disable'
```

Postgres is ready in ~2s, MySQL ~13s (poll `pg_isready` / `mysqladmin ping`).
**A narc connection takes ~5–6s to appear in `pg_stat_activity`** through rootless
podman port-forwarding — budget for that before concluding something's broken. It
cost me two false diagnoses.

### Driving narc for verification

**`docs/demo/lab.sh up` stages everything at once** — Postgres, MySQL, three TLS
certificates (expired / expiring / healthy), and generators for lock queues and
socket leaks. `lab.sh scenarios` prints the tour; the walkthrough is
`docs/demo/LAB.md`. Use it before hand-rolling any of the individual pieces
below.

`docs/demo/mtuhole.sh` stages a **real** PMTU blackhole with no root. The
topology is load-bearing and the first version got it wrong: two namespaces with
mismatched veth MTUs made the *sender's* kernel refuse the oversized sends
(ENOBUFS), so nothing reached the network and narc detected a purely local fact.
A real blackhole is remote, so it is now three namespaces —
`A ──1500── R ──1500── B(1280 on receive)` — where A has no idea and the drop is
out of sight. If you change that script, re-check with `ping -M do` that large
packets are *silently dropped* rather than locally refused.

Traps in there worth not rediscovering: `ping_group_range` inside a user
namespace only accepts gids actually mapped into it (`0 0`, not the usual wide
range); a backgrounded `sleep` holding a namespace needs its stdout redirected or
`$(...)` capturing its pid blocks until it exits; and the far end needs something
listening before `narc why` reaches past L4.

```bash
docs/demo/leak.py 15 30 &          # real CLOSE_WAIT pileup → doctor CRITICAL, exit 2
HOLD=9 docs/demo/ptyhold.py ./narc db pg --watch --interval 1s
docs/demo/record.sh                # re-record the GIF (podman only)
docs/demo/fdhog.py fds 200000      # stage fd pressure to time the ⑮ walk
docs/demo/fdhog.py sockets 20000   # stage a big socket table to time the read
```

**To see a remedy that names a real systemd unit**, stage the leak *as* a unit —
a bare `leak.py &` lands in your terminal's `.scope`, which narc deliberately
refuses to suggest restarting:

```bash
systemd-run --user --unit=narcleak --quiet /usr/bin/python3 \
  "$PWD/docs/demo/leak.py" 12 60      # absolute path: systemd-run's cwd is not yours
sleep 6 && ./narc conns | tail -3
systemctl --user stop narcleak.service; systemctl --user reset-failed narcleak.service
```

**To exercise the `/proc` fallback**, deny netlink for real rather than trusting
the branch: `docs/demo/no-netlink.json` is a seccomp profile that fails
`socket(AF_NETLINK, …)` with EPERM, and the file documents its own invocation.

`ptyhold.py` exists because **the `--watch` panels are Bubble Tea programs that
exit instantly without a TTY** — you cannot observe them by backgrounding with
stdout redirected. Note `--interval` takes a Go duration: `1s`, not `1`.

`ptyhold.py` also **answers the terminal queries Bubble Tea sends on startup**
(OSC 11 background colour, CSI 6n cursor position). A bare pty is not an
emulator, so nothing replied and every panel sat blocked for 5.02s before
painting — which looks exactly like narc hanging on its 5s `--timeout`, and I
spent a while believing it was. It isn't; the one-shot collect is 0.02s. Don't
remove those replies, and don't re-diagnose that hang.

The raw pty capture is also how to check TUI *colour*, which is otherwise
untestable: dump the bytes and look for the selection background (`ESC[48;5;236m`)
still carrying foreground codes on the same row.

## 4. Decisions made — don't relitigate these

Each was argued out; reopening costs time and the reasoning is recorded.

| Decision | One-line why |
|---|---|
| **Linux only** | The depth is kernel surface with no portable equivalent, and the remedy catalog *multiplies* per OS rather than translating. `PORTING.md` §"Why Linux only". |
| **Don't split network/db into two repos** | Cross-layer correlation is the only real moat; splitting destroys it. Split the *binary* (build tags) and the *narrative* instead. `analysis.md` §3. |
| **`db` is a probe, not a headline feature** | It loses a fair fight with `pg_activity`; as "is this dependency sick" it wins. |
| **Publish to GitHub only at MVP** | A findable repo before it's good is a real cost. Local git history was a separate question, already done. |
| **No interactive DSN prompt** | Needs `golang.org/x/term` for no-echo; `--dsn-file -` covers it with no new dependency. |
| **No subnet sweep in `doctor` by default** | A /24 is 4.4s — most of the budget — and the diff needs a prior snapshot. Belongs behind `--sweep`. |
| **Name unchanged** | I proposed Reconnaissance → **Remediation** (same acronym, and it turns the best feature into the name). **Andrea declined, 2026-07-31 — the name stays `narc`.** Settled, not pending. |
| **Capability checks measure, don't infer** | `euid` and `ping_group_range` both lie in containers. This caused a false CRITICAL. Any new capability check must send a probe. |
| **Honour a flag before refusing it** | ⑩'s brief said "error on ignored flag combos". Two of the three had an obvious meaning in the panel (`--flagged`, `--all`), so they seed its view instead. Only refuse what genuinely cannot be obeyed. |
| **`CHANGED` means identity or exposure** | Ports, MAC, hostname — not reachability. ICMP flap is shown in the detail view but never counted, or a host dropping one ping under load flips `CHANGED` every sweep. |
| **`why` blames the *first* broken layer** | Everything after it is a symptom; later rows read `not reached`. A dead route must not also be reported as a database problem. `SELF` is judged last because it isn't downstream of anything. |
| **`why` refuses a DSN aimed elsewhere** | Checked on host *and* port. Reporting another server's health as the target's would be a confident, precise, wrong answer — the worst failure this command can have. |
| **"Blackhole" means *silent* loss only** | A smaller path MTU that a hop signals with frag-needed is normal (tunnels, PPPoE) and is reported as such. Calling that a blackhole would fire the warning across a large fraction of the internet. |
| **`/proc/net/*` stays as a netlink fallback** | Netlink is filtered by some seccomp profiles and absent from kernels without the diag modules. It's also the fuzzed reader. Deleting it would trade a verified path for a ~2× gain that only appears above a few thousand sockets. |
| **narc won't name a unit it can't safely restart** | A `.scope` isn't restartable and `user@<uid>.service` is the session manager — "restart the service" there means logging the user out. Precisely wrong beats vaguely right only if you don't have to run the command. Falls back to `kill <pid>` and names the owner. |
| **SQL drivers stay compiled in** | `analysis.md` recommendation 3 (build-tag them) predates `doctor`/`why`, which need `db` for their verdict. Andrea: size isn't worth the trade. Reopen only for *dependency surface*, and then invert the default (`-tags narc_slim`). |

## 5. Open findings, in the order I'd do them

Numbering matches `analysis.md`. ①–⑭ are done (④ is fixed, recorded under ③), as
are ⑯–⑲ and ⑳–㉒ from the parser audit (§2.5).
**⑮ is the only finding still open**, and it is performance, not correctness.

**⑯⑰⑱⑲ are closed (2026-07-31).** ⑮ is the only open finding left in §5:

- **⑮** `attributeProcesses` walks every fd on the box, re-run every 2s in `--watch`.
  **Bounded, measured, and still open.** ctx is honoured between processes (so
  `--timeout` and Ctrl-C work), and the walk stops once every wanted inode has an
  owner — a *best case, not a bound*, since one unresolvable inode still costs a
  full sweep.

  **⚠ The old note here said the real fix is netlink `sock_diag`. That is wrong,
  and it was wrong in `analysis.md` and the roadmap too.** `inet_diag_msg` has no
  pid field and no attribute carries one — checked against this kernel by dumping
  every attribute it emits (`SHUTDOWN`, `CGROUP_ID`, `SOCKOPT`, `INFO`). That is
  why `ss -p` also walks `/proc/<pid>/fd`. Netlink shipped on 2026-08-01 and ⑮ is
  exactly where it was. Don't plan on netlink closing it.

  **Now measured properly** (2026-08-01), by staging a process holding N fds:
  2,668 fds → 0.01s · 22,672 → 0.08s · 102,673 → 0.38s · 202,674 → 0.74s. Linear
  at ~3.7 µs/fd, nearly all system time; at 200k fds a 2s `--watch` refresh spends
  37% of each cycle in the walk. Still non-root on a desktop — root on a busy
  server sees *more* fds, so treat these as a floor.

  **The recommended resolution is (b): stop depending on the pid.** The unit now
  carries the answer the remedy needs, and it resolves unprivileged for every
  process. Option (a) — caching inode→pid across `--watch` refreshes — helps the
  steady state only and leaves the first collect unchanged.

Two things worth carrying forward from closing the rest:

- **`subnet --json` now has exit codes**: 130 interrupted, 124 `--deadline` reached,
  and the (partial) array is still printed. Anything scripting narc should branch
  on those rather than assume 0-or-bust.
- **`docs/demo/lab.sh avblock`** stages a blocker that is *not* a client backend
  (an autovacuum worker). Getting it to stage at all needs two tricks that are
  easy to lose: the waiter must set `deadlock_timeout` high, or autovacuum simply
  yields and the window closes; and `autovacuum_vacuum_cost_limit=1` keeps the
  vacuum slow enough to still be running when narc looks.

**Phase 3 is done, and §5 is down to ⑮ alone.** Phase 4 (depth, not reach) is
underway: netlink `sock_diag` and cgroup unit attribution shipped 2026-08-01.
What's left, in order:

1. **`tcp_info` via netlink** — the half-open dead-peer flag, deferred since M2.5.
   The plumbing is already there: `dump` sets `idiag_ext` to 0 today, so this is
   setting one bit (`1 << (INET_DIAG_INFO-1)`) and decoding the attribute that
   `parseDiagSocket` already walks past. `inetDiagInfo` is defined and unused for
   exactly this reason. Cheapest remaining item with the highest user value.
2. **Agentless SSH remote** — `narc doctor user@host`. Still the real answer to
   "reach", and worth far more than a macOS port.
3. **Per-socket age and fd counts** — now genuinely cheap on netlink.
4. **⑮**, via option (b) above rather than by trying to make the walk fast.

## 6. Known gaps and unverified claims

Be honest about these; don't quietly upgrade them.

- **MSSQL session hardening is untested.** One `SET LOCK_TIMEOUT`; the image is
  ~1.5GB and needs 2GB RAM, so it was never run.
- **macOS/Windows are compile-checked only.** They are not supported and the
  `_other.go` stubs deliberately refuse.
- ~~`narc why`'s cert-expiry path is untested.~~ **Closed 2026-07-31** — the lab
  stages a genuinely expired certificate (OpenSSL `-not_before`/`-not_after`) and
  narc reports it correctly, as does `doctor`. All five acceptance failures are
  now staged against real software.
- **`internal/path` is 9.7% covered.** The bulk of it is the Linux syscall layer,
  which unit tests can't reach; that half is covered by the staged scenarios
  (`docs/demo/mtuhole.sh`, a live traceroute) instead. The judgement half —
  `classifyMTU`, `resolversDisagree` — is unit-tested. Don't read the number as
  "path is untested", and don't read it as "path is fine" either.
- **`narc path` is IPv4 only.** IPv6 needs ICMPv6 and a second code path;
  `newProber` says so explicitly rather than producing an empty walk.
- ~~**`conns` and `hostdetail` have no tests.**~~ **Closed 2026-07-31.** The wire
  parsers were the riskiest untested code and the instinct was right: testing them
  found a **remote hang** (⑳ — a cyclic DNS compression pointer wedged the whole
  sweep) and **escape-sequence injection into narc's own output** (㉑), plus an
  integer overflow the fuzzer found (㉒). All three fixed and verified against
  before/after binaries; reproducers are `docs/demo/evilmdns.py` and
  `docs/demo/evilbanner.py`. Five fuzz targets, clean over ~85 M execs.
  **Still uncovered:** `analyze`, `parseNmapServices`, `ExpandCIDR`/`incIP`, and
  `tui` beyond `text.go` (width/highlight) — the models and views.
- **The ⑤ parallelisation win is argued, not measured.** A /24 went 4.22s → 4.38s
  because ② landed simultaneously and made ICMP do real work. The gain against
  genuinely silent (firewalled) hosts comes from timeout arithmetic; I could not
  build a silent-drop benchmark (RFC 5737 space gets ICMP-unreachable from the
  gateway, and the container image has no `iptables`). **Don't quote it as measured.**
- **Unit attribution is empty inside a container.** Expected, not a bug: the cgroup
  namespace hides the host hierarchy the socket ids point at, so the lookup misses
  and narc falls back to the generic remedy. It also means **the demo GIF still
  shows `systemctl restart <svc>`** — it is recorded in a container. The README
  says so rather than leaving the reader to think that's the normal output.
  Re-recording would not change it.
- **cgroup v1 hosts are untested.** `cgroupSupported()` statfs-checks for cgroup2
  and the code degrades to no unit, but no v1 host was available to confirm.
- **`tcp_info` is requested-but-not-decoded.** `parseDiagSocket` walks past the
  attribute and `inetDiagInfo` is defined and unused; `idiag_ext` is still 0. That
  is deliberate — it's the next item, not an oversight.
- **No `CHANGELOG.md` / `CONTRIBUTING.md` yet.** `ROADMAP.md`'s changelog is
  excellent but written for Andrea, not for a contributor or a user.
- **No goreleaser, no tags, no signatures.** `build.sh` covers build + `chmod` +
  `SHA256SUMS`, so this is no longer urgent.

## 7. Open questions for Andrea

1. ~~**The rename** — Reconnaissance → Remediation?~~ **Decided 2026-07-31:
   the name stays `narc`.** Andrea's call, unprompted and unambiguous. Closed —
   don't reopen it.
2. **Two podman images left behind**, both rebuildable on demand:
   `localhost/narc-vhs` (1.2GB) and `golang:1.26` (900MB). Reclaim or keep?
3. **What's the MVP bar for publishing?** ⑦⑩⑪ are now done, so on my earlier read
   what's left is `narc why` shipped and `CONTRIBUTING.md` written. Still worth
   agreeing explicitly rather than inheriting my guess.
4. **Snapshot retention default is 20 per CIDR.** Picked to cover a week of daily
   sweeps or an afternoon of hourly ones. If you run narc on a schedule, that
   number is the one to revisit.

## 8. How to work on this

- **Verify against real state, not reasoning.** Every fix this session was checked
  against a live server, a real kernel socket table, or a real capability probe —
  and that caught four bugs that reading could not, two of them *in my own earlier
  fixes from the same session*.
- **Record corrections in the doc, don't silently overwrite.** `analysis.md` has a
  struck-through binary-size claim I got wrong, with the measurement that
  disproved it. That's the format Andrea wants.
- **Keep the changelog discipline.** Long, specific entries including what was
  verified and what wasn't. It's unusual and it's a strength.
- **Andrea asked for brutality and means it.** Lead with the real problem, give a
  recommendation rather than a survey, and say plainly when something is
  unverified or when you were wrong.
- **Commit messages carry the reasoning** — root cause, the trade-off taken, what
  was verified, what was deliberately not done.
