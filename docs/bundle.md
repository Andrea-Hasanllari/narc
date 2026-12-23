# `bundle` — one file, and an honest list of what it doesn't know

For the case narc was built for and can't finish alone: a site with no analyst on
hand and no way to reach one. The technician gets **one shot** at collection —
whatever isn't gathered now is gone until somebody drives back out.

```bash
narc bundle
```

```
✓ narc-bundle-fedora-20260801-115801.tar.gz (4 KB)
  4 collectors, 1 finding, 4 things narc could not determine
  open summary.md first: tar xzf narc-bundle-....tar.gz && ${PAGER:-less} narc-bundle/summary.md
```

The archive holds `summary.md` (read first), `manifest.json`, and the full JSON
from every collector — `doctor`, `nic`, `conns`, `caps`.

**The point isn't the archive, it's the unknowns.** "narc did not look" and "narc
looked and found nothing" read identically in an ordinary report, and that
ambiguity is what wastes the *second* site visit. So `summary.md` puts them
before the findings, and each one carries the command that would answer it:

```markdown
## What narc could not determine

Each line is a fact narc did **not** establish. None of these mean
"healthy"; they mean "unmeasured".

- **sockets owned by other users' processes** — narc ran unprivileged, so
  /proc/<pid>/fd was unreadable for other users
  - to answer it next time: `sudo narc bundle`
- **subnet inventory** — narc bundle does not sweep the network — a sweep sends
  packets, which is not always acceptable on a production or OT segment without
  asking first
  - to answer it next time: `narc subnet <CIDR> --json`
```

The summary is written to be read cold by a person **or a model**, with the
evidence beside every conclusion so a reader can disagree — narc is confident
about what it measured and only inferring what it means.

**Redaction is on by default**, and keeps what diagnoses while removing what
identifies:

| Kept | Masked |
|---|---|
| private, CGNAT and link-local addresses (they describe the fault and identify nothing outside the site) | public IPv4 → `35.190.x.x`, public IPv6 → `2001:db8:x` |
| internal hostnames | the device half of every MAC, also inside an IPv6 address made from one — the OUI stays, because the vendor is diagnostic |
| subnet masks, which are not addresses | — |

Credentials are stripped **either way**: `--no-redact` is a decision about site
identifiability, never about secrets. The manifest records exactly how much was
masked, so an analyst knows what they're missing and can ask for a re-run rather
than guess.

| Flag | Default | Meaning |
|---|---|---|
| `-o` | `narc-bundle-<host>-<ts>.tar.gz` | output file; `-` for stdout |
| `--no-redact` | off | addresses and MACs verbatim (credentials still stripped) |
| `--timeout` | 30s | whole-run budget |

Exit status: **0** written clean · **1** written with gaps · **69** could not write.
That the bundle never sweeps the network is listed in it but is not a gap, so a
bundle from root on a host with a baseline exits 0.
