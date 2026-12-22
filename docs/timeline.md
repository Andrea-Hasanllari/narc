# `timeline` — what happened, and in what order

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
[`narc drift`](baseline.md) for the rest.

`--limit` (default 30) caps the events shown; `--json` for scripts.
