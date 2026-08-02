# Contributing to narc

Thanks for looking. This file is short on ceremony and long on the two or three
things that will actually trip you up.

## The one rule

**Verify against real state, not against reasoning.**

narc is a diagnostic tool. A wrong answer delivered confidently is worse than no
answer, because someone will act on it at 2am. So every change that claims to
detect something must be checked against a real kernel, a real socket, a real
capability probe — not against what the code looks like it should do.

This is not a slogan. It is where nearly every bug in this project has been
found, including several in fixes made minutes earlier. Some examples that are
now regression tests:

- A cyclic DNS compression pointer in a 20-byte mDNS reply wedged an entire
  subnet sweep. Reading the parser did not find it; fuzzing it did.
- `sock_diag` was documented as providing the socket→pid mapping. It does not.
  A probe against a live kernel found that out before the work was built on it.
- The Modbus identity decoder counted six PDU header bytes instead of seven and
  reported every device's vendor as empty. The demo PLC found it on the first run.
- A `net.Dialer` timeout is implemented *as a context deadline*, so filtered
  ports were being reported as `unknown` — but only under parallel load.

If you cannot stage the real thing, say so in the code and in
[HANDOFF.md](HANDOFF.md) §6 rather than implying it was verified.

## Building without a Go toolchain

You do not need Go installed.

```bash
./build.sh --dev     # ./narc for this machine
./build.sh           # static release builds → dist/
```

`build.sh` re-runs itself inside a `golang:1.26` container via podman or docker
when `go` is not on PATH. Output is owned by you, not by container root.

With a local Go it just uses that. For the dev loop, the exact container
invocation is in [HANDOFF.md](HANDOFF.md) §3.

## The gate, exactly as CI runs it

```bash
gofmt -l .                  # must print nothing
go vet ./...
go build ./...
go test -race ./...
GOOS=darwin go build ./...   # boundary lint — see below
GOOS=windows go build ./...
grep -rn '"/proc' --include='*.go' . | grep -vE '_linux(_test)?\.go:'   # must be empty
```

The last three are **load-bearing, not ceremony.** narc is Linux-only, so the
cross-builds are not shipping targets — they exist to catch a Linux facility
added without a stub, which is otherwise invisible until someone tries to build
it. Both have caught real problems.

## Rules that are enforced, not just requested

Some of narc's guarantees are asserted by tests, because a comment is one edit
away from being untrue and nobody re-reads comments.

| Guarantee | Enforced by |
|---|---|
| Industrial ports never enter the default sweep | `TestDefaultPortsContainNoIndustrialPorts` — `doctor` sweeps with that set and must stay safe to run blind |
| narc never writes to a PLC | `TestRequestsAreReadOnly` checks the actual request bytes against Modbus write function codes |
| One connection, one request per device | `TestProbeOpensOneConnectionAndSendsOneRequest` counts them against a real listener |
| Completions cover every command | `completions/completions_test.go` reads `main.go`'s dispatch |

If you extend one of these areas, add to the test rather than weakening it to fit.

## Design rules worth knowing before you write code

- **A finding cannot exist without a remedy.** `doctor.NewFinding` takes the
  remedy as a required argument. If a check cannot say what to do about it, it
  has no business reporting.
- **A gap must never render as health.** Anything narc could not check is
  reported as unchecked, with the reason and usually the command that would
  answer it. "narc did not look" and "narc looked and found nothing" must never
  look the same.
- **Corroborate before escalating.** Half-duplex is a warning; half-duplex *with
  late collisions* is a fault. A duplicate MAC is a conflict unless it is in the
  VRRP range, in which case it is a failover. False CRITICALs get tools
  uninstalled.
- **Judge change, not totals.** Four million CRC errors over 400 days is noise;
  200 in the last ten seconds is the fault.
- **Probe packages return measurements, never `doctor.Finding`s.** `scan`,
  `path`, `conns`, `nic`, `conflict` and `otprobe` each carry their own severity
  type, so `doctor` can consume any of them without an import cycle and each stays
  usable alone.
- **Platform code lives behind a build-tagged file pair.** Never a
  `runtime.GOOS` branch in otherwise-portable code. See [PORTING.md](PORTING.md).

## Testing

- **Parsers get fuzzed.** Anything reading bytes off a wire, a kernel interface
  or a remote host has a fuzz target. There are eight; they have found four real
  bugs including a remote hang and an escape-sequence injection.
- **TUI models are testable headlessly** by driving `Update()` directly — see
  `internal/tui/conns_model_test.go`. No terminal required.
- **Staging scripts live in [`docs/demo/`](docs/demo/)** and each one documents
  the traps that made an earlier version of it prove nothing. Read the header
  before writing a new one; namespaces, sysfs and veth carrier all have sharp
  edges that have already cost time here.

## Commit messages

Long and specific. Explain the root cause, the trade-off taken, what was
verified and what deliberately was not. `git log` is a primary document in this
project — several decisions are only recorded there.

## Where to start

- [examples.md](examples.md) — what narc looks like in use, by symptom.
- [ROADMAP.md](ROADMAP.md) §0 — where things stand and what is worth doing next.
- [HANDOFF.md](HANDOFF.md) — environment knowledge and settled decisions. §6 is
  the honest list of what is unverified; picking one of those and verifying it
  against real hardware would be among the most valuable contributions possible.
- [analysis.md](analysis.md) — the numbered review findings ①–㉒, which are the
  shared vocabulary here.

## Reporting a bug

Include `narc caps` output — most surprises are a capability narc did not have
on that host, and it says so. If it is a wrong *answer* rather than a crash,
include what the truth was and how you know.
