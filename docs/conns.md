# `conns` — socket / connection inspector

The OS-level companion to `db`: the stuck sockets you have to kill or recreate.
`narc conns` reads the host's connection table, attributes each socket to its
**owning process**, and flags the pathological states. **Read-only** — narc
prints the exact remediation command; it never kills a socket or restarts a
service.

```bash
narc conns
```

```
fedora  47 sockets  22:44:05

⚠ close-wait pileup: python3(224382) in narcleak.service ×12

PROCESS                     PIDS       SOCKETS  STATES                        TOP PEER          FLAGGED
python3 [narcleak.service]  224382     12       CLOSE_WAIT 12                 127.0.0.1 (12)    12
…                                                                                               (the other apps on the host)
(no owner)                  —          18       FIN_WAIT2 12 · TIME_WAIT 6    127.0.0.1 (12)

12 flagged sockets:

PROTO  LOCAL            REMOTE           STATE       PID     PROCESS  RXQ  TXQ  FLAGS
tcp    127.0.0.1:44989  127.0.0.1:58984  CLOSE_WAIT  224382  python3  1    0    close-wait
tcp    127.0.0.1:44989  127.0.0.1:58972  CLOSE_WAIT  224382  python3  1    0    close-wait
...

processes under pressure:
  python3(224382)  12 sockets  [close-wait-pileup]
    → app is not close()ing sockets — restart it: systemctl --user restart narcleak.service   (or: kill 224382)

narc conns --all lists every socket · --watch is the live panel
```

One row per **app**, not per process: a browser's twenty pids are one line, and
the unit is in brackets. Flagged sockets are listed underneath; `--all` lists every
socket, `--flagged` only the flagged ones.

Anomaly flags: **CLOSE_WAIT pileup** (app leaking sockets), **TIME_WAIT / ephemeral-port
pressure** (port exhaustion), **SYN_SENT storm** (path to a peer broken — or, when the peer is this host, a
local listener whose accept queue is full, which narc names instead of blaming the network) / **SYN_RECV
storm** (accept-backlog stall or SYN flood), **socket-hog** fd pressure, and
**half-open connections to a dead peer** — each with a copy-pasteable `→`
remediation line.

That last one is the socket anomaly no other tool reports. A peer that vanished
leaves this side `ESTABLISHED` indefinitely; `ss` and your application both show
it healthy while it holds a pool slot. narc reads the kernel's own
retransmit/backoff state out of `tcp_info` and says so. It will not fire on an
idle pooled connection — see [the discriminator](../examples.md#the-half-open-connection-nothing-else-reports).

**Who owns a socket.** narc answers this two ways, and they fail independently:

- **The unit**, from the socket's cgroup, via netlink. Works **unprivileged, for every
  process on the box** — an ordinary user gets `systemd-resolved.service` and `cups.service`
  for root-owned sockets. This is what the `→` line names, and it is why `python3(40799)` is
  reported as `python3(40799) in narcleak.service`: a bare `python3` is useless on a host
  running six of them.
- **The pid**, by matching socket inodes against `/proc/<pid>/fd`. Run as **root** to
  attribute sockets owned by other users' processes; own processes resolve unprivileged.
  Only the processes in the sockets' own cgroups are read, and owners are remembered
  between `--watch` refreshes, so a box with 200,000 open fds costs milliseconds, not
  most of a second.

narc will only print `systemctl restart` for a unit it can safely name. A `.scope` isn't
restartable (systemd adopted the process rather than starting it), and `user@1000.service`
is the session manager — naming it would tell you to log the user out to fix one leaking
app. In those cases the line falls back to `kill <pid>` and says what the owner is.

Unit attribution needs the host's cgroup tree, so **it is empty inside a container**: the
cgroup namespace hides the host hierarchy the socket ids refer to. Everything else works
normally there.

**Examples by scenario**

**"A service is leaking sockets — who, and how do I fix it?"**
```bash
narc conns --flagged        # just the anomalies + the remediation lines
```

**"Watch the CLOSE_WAIT count while I restart the app."**
```bash
narc conns --watch
```

**"Include listeners and UDP too."**
```bash
narc conns --listen --udp
```

**"Feed the socket table to jq / a ticket."**
```bash
narc conns --json | jq '.pressure'
```

## `conns` flags

| Flag | Default | Meaning |
|---|---|---|
| `--json` | off | print JSON instead of a table |
| `--flagged` | off | show only sockets narc flagged as anomalous — with `--watch`, opens the panel on that view |
| `--watch` / `-w` | off | live auto-refreshing TUI panel |
| `--interval` | 2s | refresh interval in `--watch` mode |
| `--listen` | off | include `LISTEN` sockets |
| `--udp` | off | include UDP sockets |
| `--timeout` | 5s | collect timeout |
| `--close-wait` | 10 | flag a process with ≥ this many `CLOSE_WAIT` sockets (socket leak) |
| `--time-wait` | 2000 | flag ≥ this many total `TIME_WAIT` sockets (ephemeral-port pressure) |
| `--syn-sent` | 20 | flag a process with ≥ this many `SYN_SENT` sockets (path to the peer broken) |
| `--syn-recv` | 100 | flag ≥ this many total `SYN_RECV` sockets (accept backlog stall or SYN flood) |
| `--socket-hog` | 200 | flag a process holding ≥ this many sockets (fd / connection-pool leak) |

All five thresholds are a count to flag *at or above*, so the minimum is 1 — `0`
would flag every process and narc says so rather than producing a report where
everything is an anomaly.

Connections that a service never accepted are `ESTABLISHED`, or in `CLOSE_WAIT` once
their clients have gone. No process owns them, so narc names the listener: it "turns new clients
away" (exit 2) when its queue is full, one has waited 5 s and none is accepted in 3 s more.
With room in the queue it "accepted no client in 3 s" (exit 1): it is stuck, or busy with each
client for longer than that. Else it is "slow to accept" (exit 1). Clients that
still wait count as well. Their flag is `not-accepted`; `--close-wait` sets how many it
takes, and fewer are enough when they fill the queue.

Exit status: **0** no red flags · **1** worth knowing · **2** broken now: a process
leaking sockets, connections that can't be made, or three or more half-open to one peer.
The same reading as `doctor`.

`--json` and `--watch` are mutually exclusive and narc errors rather than
quietly picking one: the panel is interactive, so there is nothing to pipe.

> **Backends:** netlink `sock_diag` with `/proc/net/*` as a verified fallback.
> `conns` is local-only; the agentless SSH path exists today for
> `baseline save --host` and extending it to `conns` is on the roadmap.
