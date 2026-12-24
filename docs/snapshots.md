# `log` / `diff` — what changed, and when

narc records each complete sweep, unless you use `--no-snapshot` or `--json`. These
make that history addressable instead of a badge in a header.

```console
$ narc log 192.168.1.0/24
narc · log · 192.168.1.0/24   3 sweeps stored

2026-12-24 05:02:12 (0s ago)  4 hosts  no change
2026-12-24 05:02:07 (4s ago)  4 hosts  +2 new  ·  ~1 changed
2026-12-24 05:02:03 (9s ago)  2 hosts  · oldest stored sweep, nothing to compare against
```

```console
$ narc diff 192.168.1.0/24 2 latest
narc · diff · 192.168.1.0/24
  2026-12-24 05:02:03  →  2026-12-24 05:02:12   (9s apart)

+2 new  ·  ~1 changed

+ NEW      192.168.1.169
+ NEW      192.168.1.171
~ CHANGED  192.168.1.254

~ 192.168.1.254
    + ports opened: 443,445
    MAC changed: 00:00:5e:00:53:99 → 00:00:5e:00:53:01
    hostname changed: "oldname" → "router.lan"
```

A sweep is named by any of:

| Selector | Means |
|---|---|
| `latest`, `now` | the most recent sweep |
| `prev`, `previous` | the one before that |
| `<n>` | n sweeps back (`0` is the newest) |
| `<duration>` | the newest sweep at least this old — `24h`, `168h` for a week |
| `<timestamp prefix>` | `2026-07-29`, `2026-07-30T10`, `20260730T101500` |

Both default to the network this host is on when no CIDR is given (they only
read what is stored). `narc diff` with no selectors compares the two most recent. Selectors are
ordered oldest → newest before diffing, so `NEW` and `GONE` always mean what they
say, and naming the same sweep twice is an error rather than a silent "no
changes". Both commands take `--json`; `narc log --full` lists every changed host
inline, and `--limit` (default 20) caps how many sweeps `log` shows.

Retention still applies — see [What narc stores](#what-narc-stores-and-how-to-get-rid-of-it).

## What narc stores, and how to get rid of it

These files contain **hostnames and MAC addresses of the network that was
swept**. If you carry narc between customer sites, that matters.

```bash
narc snapshots                      # what's stored, how old, how much space
narc snapshots --json               # the same, for a script (narc.snapshots/1)
narc snapshots path                 # where (honours $XDG_DATA_HOME)
narc snapshots prune --dry-run      # what retention would remove
narc snapshots prune --keep 5       # tighter than the default
narc snapshots prune --older-than 720h
narc snapshots purge --cidr 10.10.0.0/24 --yes   # one network, gone
narc snapshots purge --yes          # everything, including the latest pointers
```

- **Retention is automatic**: every sweep keeps the newest 20 snapshots *per
  CIDR* and deletes the rest. Sweeping one network never ages out another's.
- **Files are written `0600`**, and the directory `0700`.
- **`narc subnet --no-snapshot`** runs without recording anything. You still get
  the diff against the previous snapshot — only the write is suppressed.
- **`narc subnet --json` writes no snapshot** unless you add `--snapshot` (for a
  scheduled run that should build history), so by default it leaves no trace.
- `purge` also deletes the `-latest` pointers, so the next sweep of those
  networks has nothing to diff against and reports every host as `NEW`. That's
  why it insists on `--yes`.

**Baselines are the second thing narc keeps**, and `narc snapshots purge` does
*not* touch them — deliberately, because a baseline is a named reference point
someone chose to record, and silently deleting how a plant looked at
commissioning would defeat the whole purpose. They live beside the snapshots and
hold the same kind of data (hostnames, MACs, open ports), plus this host's own
listening ports:

```bash
narc baseline list          # what's stored, and where
narc baseline path          # the directory, to copy a baseline in or out
narc baseline rm <name>     # delete one
```

Unlike snapshots there is **no automatic retention** on baselines. If you carry
narc between customer sites, that is the file to remember.
