# resume-from-here

Handoff notes for picking narc back up cold. Everything here is either
**environment knowledge that isn't discoverable from the code**, or a **decision
already made that shouldn't be relitigated**. Substance lives elsewhere — see the
doc map below.

Last session: **2026-07-30**. 6 commits on `main`, no remote, no tags.

---

## 1. Where things stand

The June/July draft (`subnet`, `db`, `conns`, host detail) was reviewed end to
end, then hardened over one session. What changed:

- **`narc doctor` exists** and is now the product's front door — one command, no
  args, ranked verdict, a fix line on every finding.
- **Linux is the declared target**, enforced by build-tagged file pairs and two CI
  lints, not just stated in a doc.
- **9 of 19 review findings fixed** (①–⑥, ⑫–⑭), each verified against real state
  rather than reasoned about.
- **Phase 0 acceptance met**: a stranger can clone, build, test, and knows the
  licence (MIT).
- **Demo GIF recorded** and reproducible.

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
grep -rn '"/proc' --include='*.go' . | grep -v '_linux\.go:'   # must be empty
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

```bash
docs/demo/leak.py 15 30 &          # real CLOSE_WAIT pileup → doctor CRITICAL, exit 2
HOLD=9 docs/demo/ptyhold.py ./narc db pg --watch --interval 1s
docs/demo/record.sh                # re-record the GIF (podman only)
```

`ptyhold.py` exists because **the `--watch` panels are Bubble Tea programs that
exit instantly without a TTY** — you cannot observe them by backgrounding with
stdout redirected. Note `--interval` takes a Go duration: `1s`, not `1`.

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
| **Name unchanged** | I proposed Reconnaissance → **Remediation** (same acronym, and it turns the best feature into the name). Andrea hasn't decided; **do not rename unilaterally.** |
| **Capability checks measure, don't infer** | `euid` and `ping_group_range` both lie in containers. This caused a false CRITICAL. Any new capability check must send a probe. |

## 5. Open findings, in the order I'd do them

Numbering matches `analysis.md`. ①–⑥ and ⑫–⑭ are done (④ is fixed, recorded under ③).

**Correctness first — these produce wrong answers:**
- **⑦** `snapshot.Diff` reports false `CHANGED` whenever a MAC ages out of the ARP
  cache. `HostDiff` in the same file already gets this right — unify them.
- **⑩** Flags accepted then silently ignored: `--json` in `db --watch`, `--flagged`
  in `conns --watch`; and `conns`' syn-sent/syn-recv/socket-hog thresholds have no
  CLI flag at all.
- **⑪** Snapshots grow forever, no prune, no `--no-snapshot`. Has a privacy edge:
  they hold client hostnames/MACs with no documented lifecycle.

**Then UX (both visible in the TUI every time):**
- **⑧** Selecting a row strips its colour — `stripANSI` on the selected line kills
  exactly the semantics you most want to see.
- **⑨** `pad()` counts runes, not display width; CJK NetBIOS names break alignment.
  `runewidth.StringWidth` is already a transitive dep.

**Then performance:**
- **⑮** `attributeProcesses` walks every fd on the box, re-run every 2s in `--watch`,
  and ignores ctx. Real fix is netlink `sock_diag` (Phase 4).
- **⑯** `visibleSockets()` allocates + sorts on every keypress.
- **⑰** `runJSON` has no timeout and no signal handling — Ctrl-C mid-sweep gives
  zero output, bad for the flag whose purpose is piping.
- **⑱** `collectBlocking` ignores ctx and only sees client-backend blockers.
- **⑲** `bannerScan` reports `closed` for ports that were merely filtered.

**Bigger, and more valuable than any of the above:** Phase 3 `narc why <target>` —
walk L3 → L4 → TLS → app → dependency and name the layer that broke, ending in a
single verdict line. That's the moat feature and the thing nobody else does.

## 6. Known gaps and unverified claims

Be honest about these; don't quietly upgrade them.

- **MSSQL session hardening is untested.** One `SET LOCK_TIMEOUT`; the image is
  ~1.5GB and needs 2GB RAM, so it was never run.
- **macOS/Windows are compile-checked only.** They are not supported and the
  `_other.go` stubs deliberately refuse.
- **`conns`, `hostdetail`, `tui` have no tests.** The riskiest untested code is the
  hand-rolled wire parsers (`parseNBStat`, `parsePTRAnswer`/`readName`,
  `parseHexAddr`) — pure functions over bytes, no excuse.
- **The ⑤ parallelisation win is argued, not measured.** A /24 went 4.22s → 4.38s
  because ② landed simultaneously and made ICMP do real work. The gain against
  genuinely silent (firewalled) hosts comes from timeout arithmetic; I could not
  build a silent-drop benchmark (RFC 5737 space gets ICMP-unreachable from the
  gateway, and the container image has no `iptables`). **Don't quote it as measured.**
- **No `CHANGELOG.md` / `CONTRIBUTING.md` yet.** `ROADMAP.md`'s changelog is
  excellent but written for Andrea, not for a contributor or a user.
- **No goreleaser, no tags, no signatures.** `build.sh` covers build + `chmod` +
  `SHA256SUMS`, so this is no longer urgent.

## 7. Open questions for Andrea

1. **The rename** — Reconnaissance → Remediation? Proposed, not decided.
2. **Two podman images left behind**, both rebuildable on demand:
   `localhost/narc-vhs` (1.2GB) and `golang:1.26` (900MB). Reclaim or keep?
3. **What's the MVP bar for publishing?** My read: ⑦⑩⑪ fixed, `narc why` shipped,
   `CONTRIBUTING.md` written. Worth agreeing explicitly.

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
