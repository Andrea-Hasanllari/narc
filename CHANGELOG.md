# Changelog

All notable changes to narc, for people who use it.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
narc uses [semantic versioning](https://semver.org/). Until 1.0 the CLI surface
may still change; anything that would break a script is called out explicitly.

> A much longer engineering account — what was tried, what was measured, what
> turned out to be wrong — lives in the commit messages. This file is the
> user-facing summary.

## [Unreleased]

## [0.1.0] - 2026-12-23

The first release. "Fixed" and "can break a script" below compare with builds made
from source before it.

### Changed

- **narc is under the GNU General Public License, version 3 or later.** It was under MIT
  before the first release. Using it is as free as it was; whoever passes it on, changed
  or not, passes on the source too.

### Added

- **`narc` on its own is a live console** (`narc ui`): Doctor, Hosts, Conns,
  Path and DB as tabs. Doctor re-checks every 30s (`--every`) and logs each finding as it
  appears and clears; `y` walks any host or connection with `why` in an overlay;
  `h` opens a live Path tab on it — hops re-walked every second with per-hop loss
  and latency, and the MTU verdict. Conns shows one row per app, with its socket
  count over time. DB is `db --watch` on `$NARC_DSN`: it connects when first
  opened, reads only while on screen, and leaves a refused login to you. Piped, bare `narc` still prints the usage.
- **`narc doctor`** — one command, no arguments, ranked verdict. Works out where
  the machine sits, runs every cheap check concurrently under one deadline. Every
  finding carries a copy-pasteable fix.
- **`narc why <host[:port]>`** — walks DNS → L3 → L4 → TLS → APP → DEP plus what
  this host is doing to the peer, and names the *first* broken layer. Everything
  after it reads `not reached`.
- **`narc nic`** — the physical layer every other command sits on. Wire errors
  (CRC, frame alignment), duplex mismatch, host-side drops, link flap. Judged as
  change over a sampling window, never as lifetime totals.
- **`narc conflicts`** — duplicate addresses, an address of this host answered by
  something else, and devices on this wire from another network. Reads the ARP
  cache; sends nothing. Recognises VRRP/HSRP/CARP failover and does not alarm on it.
- **MAC vendors.** Sweeps name who made each device from an embedded copy of
  IEEE's MA-L registry ("Raspberry Pi", "Tuya Smart"), and call a private,
  locally administered address "randomized" — which is most phones now. Shown
  in the Hosts tab (where it outlives the MAC column at 80 columns), the host
  detail, `narc subnet`'s table, and `.vendor` in JSON. The table is generated from
  the list IEEE publishes (22 December 2026, 40,767 prefixes).
- **`narc doctor` sees past the gateway.** The uplink (tcp/443 to two anycast
  addresses), broken IPv6, listen-queue overflows naming the full listener, TCP
  retransmit rate, conntrack fill and the Wi-Fi link (signal, rate, retries via
  nl80211) — all unprivileged, judged over a one-second sample. A gateway that
  ignores ping but forwards traffic is no longer reported as down. `narc nic`
  shows a radio's rate and signal.
- **`narc doctor` checks the route it uses, the clock, and for a login page.**
  Equal-metric default routes on two interfaces, a VPN that carries IPv4 while
  IPv6 goes around it, and an egress MTU wrong for its interface; a clock off by
  minutes (against the `Date` of one plain-HTTP request) or not synced at all;
  and a captive portal, from that same request being redirected or rewritten. A
  dead tunnel is named as the tunnel, not as the router's uplink.
- **`narc why --every 30s`** catches the fault that comes and goes: it re-walks
  on an interval and prints only when the answer changes (exit status, culprit,
  or a layer's status — not a measurement). `--until-change` exits at the first
  one; `--exec` runs a command on each, with `NARC_WHY_*` set and the report on
  stdin. With `--json`, one report per change.
- **`narc why` times HTTP.** On a port that speaks HTTP, one `GET` (the path of
  a pasted URL, or `/`) split into DNS / connect / TLS / first byte / transfer,
  with status and redirect target. A long first byte behind a quick network is
  called "the server is slow, not the network". JSON: `.http`.
- **`narc path <host>`** — hop walk, real path MTU including *silent* blackholes,
  and whether the configured resolvers agree, over IPv4 and IPv6 (`-4` / `-6`).
  No root required.
- **`narc conns`** — socket inspector with owning process **and systemd unit**.
  CLOSE_WAIT pileups, port exhaustion, SYN storms, and **half-open connections to
  a peer that has stopped answering** — the anomaly no other tool reports.
- **`narc baseline` / `narc drift`** — record the machine while it is known good,
  then report what changed: services that appeared or stopped, links that
  renegotiated, error counters accumulated since commissioning.
- **`narc baseline save --host user@host`** — collect a remote Linux host over
  SSH with nothing installed on it, in one round trip.
- **`narc compare <a> <b>`** — diff two recorded baselines, suppressing what two
  machines are supposed to disagree about.
- **`narc timeline`** — every sweep and baseline on one axis.
- **`narc bundle`** — one emailable archive with an explicit account of what narc
  could **not** determine. Redacted by default.
- **`narc ot <host> --yes`** — read-only identification for Modbus/TCP,
  EtherNet/IP and OPC UA. Opt-in per run; never reached by `doctor`.
- **`narc subnet --ports ot`** — the industrial port set, opt-in.
- **`narc subnet --json --snapshot`** — record a headless sweep so scheduled runs
  build history for `log` and `diff`.
- **Shell completions complete every flag**, generated from each command's own
  `--help` (`go run ./completions/gen ./narc`), with a test that fails when one
  is missing. `baseline save --help` and `snapshots prune|purge --help` now list
  their flags.
- **Connects stuck to this host's own port** are told apart from an unreachable
  peer: `conns` and `doctor` name the local listener and say whether its accept
  queue is full, instead of "check route + firewall".
- **`narc caps`** — what this build can do on this host, and what each gap costs.
- Shell completions (bash, zsh, fish), a man page, and an install script that
  refuses a download it cannot verify.
- **The licences of the libraries inside the binary** come with every release
  archive, in `THIRD_PARTY_LICENSES.txt`.

### Security

- **Text from a database can no longer drive your terminal.** `narc db`, its panel,
  and the database lines in `why` and `doctor` printed queries, application names and
  server errors as they came, escape sequences included, so any user of the database
  could retitle the window or repaint lines during an incident. Control characters
  and text-reordering marks are now removed, on screen and in `--json`.
- **A password in a URL is not printed.** `narc why postgres://user:password@host/db`
  showed it, in `--json` too, and then said the name does not resolve. User and password
  are now dropped. A database URL that can't be read, because of a `/` or a bare `%` in
  the password, is refused without quoting it, in `narc db` and `doctor`.
- **`narc baseline save --host` takes a host and nothing else.** ssh read a value that
  starts with `-` as an option, and `-oProxyCommand=…` runs a command on your own machine.
  `--ssh-timeout` now also ends an ssh whose proxy command hangs, and narc stops reading a
  host that sends more than 64 MB.
- **`narc bundle` masks its manifest too.** Reasons and errors in `manifest.json` kept
  public addresses while the file said `redacted: true`. An IPv6 address made from a MAC
  loses the device half, like the MAC itself.
- **No other machine can drive your terminal either.** Names that devices announce over mDNS
  and NetBIOS, reverse DNS, certificate subjects, industrial device names, what an SSH
  server says and names on a remote host all go through the same cleaning.
- **Industrial ports get a connection and nothing else.** `narc why plc:44818` and the host
  detail tried a TLS handshake there, and `--deep` let nmap send its probes, while the
  docs promise that no payload is sent.

### Fixed

- Release binaries are built with Go 1.26.12 and current `golang.org/x` libraries.
  With the versions pinned before, `govulncheck` listed 21 published
  vulnerabilities that narc's code could reach.
- **A database is no longer called healthy when narc was not allowed to look.** To a user
  without monitoring rights, PostgreSQL masks other users' sessions and MySQL leaves them
  out, so `narc db`, `doctor`, `why` and the console showed "no red flags" over a blocked
  database. They now say what was not checked and print the `GRANT` that fixes it. On
  PostgreSQL a blocked session is found even without the grant. A masked replica's lag no
  longer reads as `0B`. **Can break a script:** `narc db` exits 69 in place of 0 when the
  sessions are hidden and nothing else is wrong. JSON gains `not_checked`.
- **A busy database is no longer called blocked.** Any lock wait narc happened to catch, of
  a few milliseconds too, was a blocking chain: CRITICAL in `doctor`, exit 2 in `db`. A
  session now has to have waited a second. Shorter waits are counted, as `momentary_waits`
  in JSON, and `blocking` is empty when there is nothing else; `lock_wait_ns` says how
  long each session has waited.
- **A PostgreSQL standby reports its own replay.** One that had stopped replaying read "no
  red flags". A paused replay and a lag over `--repl-lag` are now flagged, and a standby
  with no connection to its primary is listed under "not checked". A standby that feeds
  another standby made `narc db` fail; it no longer does.
- **The report `why --exec` hands to its command has the `schema` key**, like the one
  `--json` prints.
- **A replica that has caught up is no longer flagged as lagging.** PostgreSQL goes on
  showing the last lag it measured, so one that had just recovered read `lagging 35s`
  with 0 bytes to go, and `narc db` exited 1.
- **MySQL replication that has stopped is flagged.** The server gives no lag for a replica
  that stands still, so one stopped by an error read "no red flags", exit 0. `narc db`
  now quotes the server's error. **Can break a script:** it exits 1 there.
- **A PostgreSQL replica that has disconnected is noticed**, if it uses a replication slot:
  `narc db`, `doctor` and `why` flag the slot nothing is connected to, and `narc db` says
  how much WAL it keeps. A logical slot is flagged once that passes `max_wal_size`. JSON
  gains `idle_slots`. **Can break a script:** `narc db` exits 1 there.
- **`narc why` says what it could not check in a database.** It did so only when sessions
  were hidden, so a standby cut off from its primary was "no blocking" and nothing more.
  `doctor` no longer calls such a database healthy.
- **A replica's name can no longer make a finding critical.** `doctor` and `why` looked for
  the word "blocking" in the text, so a lagging replica called `nonblocking-1` was
  CRITICAL. Replication findings also have a remedy of their own, where they said to
  "pick a victim".
- **MySQL's own replication threads are no longer "long-running queries".** Every healthy
  replica was flagged, exit 1, a minute after it had caught up.
- **`limits` in a baseline and `unchecked` in `drift` and `compare` are always in the
  JSON**, as `[]` when there is nothing to list.
- **A receiver that doesn't say what it has replayed is no longer judged by it.** A healthy
  `pg_receivewal` was flagged as lagging. Its lag is now what it has not received yet,
  and whether it saved or applied the rest is listed under "not checked".
- **`why` says what it did not check beside a warning.** After a slow name lookup it said that
  "nothing is down" though its time ran out before the port had answered.
- **`db` sees every replication connection of a MariaDB server.** One with a name of its own
  was left out, so a stopped replica had "no red flags", exit 0.
- **`doctor` notices when real names can't be looked up.** A DNS server that answers for its own
  part while its upstream is dead passed as healthy, exit 0. It is now a warning. When the
  captive portal check gets no answer, that is listed as not checked.
- **`doctor` no longer says that a gateway "is there" because of an old answer.** One that had
  died within 45 s passed, and the advice was to look beyond it.
- **`conns` and `doctor` report leaking sockets of processes they may not see.** Without root,
  another user's service with many sockets in CLOSE_WAIT was "no leaks", exit 0. It is
  now reported with its unit, port or peer, exit 2.
- **`conns` and `doctor` name a service that has stopped accepting connections.** Its clients
  connect and wait or go away, and no process owns those connections. That is exit 2 when its
  queue is full, one has waited 5 s and none is accepted in 3 s more, else a warning. The
  sockets have the flag `not-accepted`. `why` no longer calls them a leak of this host.
- **A systemd unit is named only if its name can be one.** Any user can give a cgroup a name
  with shell or terminal control characters, and narc printed it in a command to paste.
- **`doctor` reports dead DNS servers once,** not also as a name that can't be looked up.
- **`doctor` reports a resolver that is silent for real names.** One that answers narc's test
  name by itself and gets no further was "answering", and the run "nothing wrong found".
- **`nic` no longer calls the port of the default route unused.** Started without its cable, it
  had "never carried traffic", exit 0. It is now critical.
- **`drift` no longer prints "nothing has changed" with exit 69,** when a part could not be read.
- **`why` judges a web server by `GET`, not by `HEAD`.** One that does not know `HEAD` (501)
  was "erroring", exit 1. One that failed `HEAD` with a 502 and served its pages was
  "the application behind it is not up", exit 2. The first is now healthy, the second a
  warning that shows both answers.
- **`why` no longer calls a web server healthy that gives a `GET` no answer.** One that closed
  or reset every request was exit 0, with the failure in a note. It is a warning now.
- **`why` no longer calls an HTTPS port healthy that refuses every handshake.** One without a
  usable certificate, for example, answers plain HTTP with a `400`, and narc read that as a
  healthy page on a port that is "not TLS", exit 0, on 443 too. When you ask by name it is a
  warning now, exit 1, with the server's reason. By address TLS and APP are "not checked",
  because a server that hosts many sites wants a name. So they are when the server may only
  want a cipher that narc does not offer, or sends a certificate that narc cannot read: other
  clients may get in. A private key that does not belong to the certificate is a warning by
  address too, and has its own remedy.
- **`why` no longer calls an HTTPS service on an unusual port healthy when no handshake
  succeeds there.** On 8080, say, a redirect to `https` on the same port was taken for a healthy
  plain web page, exit 0. It is a warning now, exit 1, and names both causes: TLS that is
  stuck or set up wrong, or a plain port that belongs behind a proxy. When the redirect names
  another host, or the answer is a `400`, TLS and APP are "not checked".
- **`why` knows a server that does not speak HTTP by how its answer begins.** SSH on 8080
  could be a warning about a broken web answer. APP is "not checked" now.
- **`why` says "the far end is healthy" beside a socket leak only when it is.** It also did
  for a service that had answered nothing, or that narc had not asked. Connections stuck in
  SYN_SENT are no longer "on this host": the target does not answer them.
- **`db` no longer shows `lag=0B` for a MySQL or MariaDB replica.** Those servers don't say how
  many bytes are missing, also when replication has stopped. It is `—` now, also for a
  receiver that PostgreSQL or SQL Server has no position of, and JSON gains `lag_bytes_known`.
- **`why` no longer calls a service healthy that never answers.** A stuck process still accepts
  connections, because the kernel does it. On a web, TLS, PostgreSQL or Redis port that
  is now a warning, exit 1; on others APP is "not checked".
- **`why` out of time during the web request exits 69,** not 0, and no longer calls a server
  stuck that had less than its full wait.
- **`why` calls the target's IPv4 broken only when it is.** It also did when this machine has
  no IPv4 itself, and, with no port named, when only ping was dropped.
- **Dropped large pings alone are no longer a blackhole.** Many firewalls drop them while TCP
  is fine. This can break a script: `narc path` exits 1 for it, not 2, and says how to
  tell. `narc why` exits 2 only when a web answer also stalls with a hole in what TCP
  received, else 1. When larger TCP packets do arrive, that direction is fine, and it says so.
  For a service that is only silent it names both causes: a blackhole, or a stuck service.
  In `narc path --json`, `mtu.blackhole` means that large pings vanish. The
  search for the size is faster too: 2.7 s instead of 8.2 s on a staged path.
- **A blackhole behind a tunnel is found.** When one hop reported its smaller limit, `path`
  and `why` called every smaller one "signalled correctly" too, exit 0, also when packets
  below that limit vanished.
- **`why` says "no DNS server answered" only when none does.** A dead first server and a few
  search domains can take a lookup past narc's 8 s, though the name resolves in the end.
  narc now asks each server directly, and says that the lookup did not finish: exit 69,
  not 2.
- **`baseline save --sweep` counts the hosts that are there.** It stored and counted every
  address of the subnet, so an empty /28 had "14 hosts".
- **`why http://host/a%20b` asks for that page.** It asked for `/a%2520b`, and could report
  a 404 for a page that is there.
- **`m` in the Path tab no longer adds a second walk every second.** It did when pressed
  between two rounds, and each press could add one more.
- **`r` in a host's detail no longer leaves a ping running.** Each press started one more
  that went on until narc ended, also after the view was closed.
- **A machine without free file descriptors is not a broken network.** `doctor` said that no
  DNS server answers, and `why` that a name or a port is dead, when narc could not open a
  socket to ask. Both now say what was not asked; `why` exits 69.
- **`why` no longer reports another SQL Server instance's health.** A `$NARC_DSN` that names
  an instance and no port (`sqlserver://db1/SALES`) was taken for the server on 1433,
  and the driver connected to the instance's own port. Put the port in the DSN.
- **Output sent to `/dev/null` is not a terminal.** `narc subnet <CIDR> >/dev/null`, as in
  a cron job, tried to open the live panel and exited 69. It now runs as it does into a
  file or a pipe.
- **No command ignores an argument.** `narc snapshots purge --yes 192.0.2.0/24` deleted
  the sweeps of every network, and `narc doctor db01` answered about this host. Commands
  that take no argument, or got one too many, now exit 64 and say what to type. To
  purge one network: `--cidr 192.0.2.0/24`.
- **A dead first DNS server no longer means that a name does not exist.** `why` gave a
  lookup 3 s, and the system asks the second server only after 5 s. The limit is now
  8 s, and a lookup of 4 s or more is a warning, exit 1. When no server answered at
  all, `why` says that, and not "does not resolve". The same goes for servers that can't be
  reached, or that fail.
- **`doctor` reports port exhaustion that no process owns.** Thousands of sockets in
  TIME_WAIT, or a full SYN backlog, were left out unless a process was flagged as well,
  and the line said "no leaks, port pressure". They are now a warning, exit 1, as in
  `narc conns`. A process with two faults gets the remedy of each.
- **The console's Path tab no longer freezes while a name is looked up.** With a slow DNS
  server nothing on the screen moved for up to 3 s.
- **A mistyped target exits 64 in every command.** `path host:99999`, `path -6` with an
  IPv4 address, `subnet notacidr`, a network above `--max-hosts` and `baseline save a/b`
  exited 69, which means that narc could not do the job.
- **A fault inside narc costs one check, not the whole report.** A panic while reading an
  answer from the network ended `doctor`, `why` or a sweep with exit 2, "broken". The
  check now says that it failed, and a panic anywhere else exits 69.
- **Two `doctor` lines no longer claim too much.** A conntrack table is CRITICAL, exit 2,
  only when it is full; from 80 % it is a warning, exit 1. It said that connections were
  being dropped from 95 %. And "no physical-layer errors" is only said when the counters
  were read twice.
- **A switch that announces itself is no longer a full ring buffer.** `nic` and `doctor`
  warned of lost frames, exit 1, when only `rx_dropped` or `rx_nohandler` rose. The
  kernel also counts frames there that nothing listens for. That is now a note.
- **A DNS resolver that answers with an error is not a dead one.** `doctor` called a
  resolver that said SERVFAIL "not answering", CRITICAL, exit 2, and took REFUSED for
  healthy. Both are now a warning that names the answer, exit 1. The question is sent
  a second time after 1 s, so one lost packet is not a dead resolver.
- **`narc why` says when it can't tell, and exits 69.** Without a way to send ICMP and with
  no port answering, it said "healthy" and exited 0. When `--timeout` ended the walk
  before a probe had its full wait, it blamed the network, or one address family, and
  exited 1 or 2. The rows now say that the time ran out.
- **The console shows a result only under the host it belongs to.** Leaving a host's detail
  or a `why` walk early and opening the next could show the first one's services,
  certificates or verdict there.
- **`baseline save --host` records the other host's gateway and resolvers.** It stored
  those of the machine narc ran on, so `compare` never saw that two hosts routed or
  resolved differently. Take such baselines again.
- **What a baseline could not read is no longer a difference, or silence.** With
  `baseline save --host`, a socket table that the SSH user may not read was left out
  without a word, and `compare` listed its services as missing. Such parts are now left
  out of the comparison and named. `compare` printed them only when there was a
  difference. `compare` and `drift` exit 69 instead of 0 when a part is missing and
  nothing else differs. A bundle says that a stored baseline is damaged, where it said
  that there was none.
- **An interrupted `narc baseline save --sweep` stores nothing.** Ctrl-C during the sweep
  saved the part that was done, and `drift` then compared against half a network. `drift`
  itself stops too. Both exit 69.
- **`narc db mysql` reads every replication channel.** Only the first was looked at, so one
  that had stopped behind a healthy one was missed. For MySQL and SQL Server, a list that
  breaks off half way is now reported as not checked.
- **`narc why` no longer reports another database's health as the target's.** `$NARC_DSN`
  was matched on the first part of the name, so 10.0.0.5 passed for 10.9.9.9, and
  db.one.example for db.two.example. A host in the DSN's `?host=` was not seen at all.
  When narc can't tell which server the DSN means, the DEP row is skipped.
- **A peer that vanished is told from one that is slow.** `narc conns` read unanswered
  keepalive probes as "the peer's buffer is full, not the network". Such a connection is
  now `dead-peer`, and `doctor` counts it. A full buffer, `zero-window`, was missed as
  long as the peer answered, and is now flagged.
- **Packet loss is no longer mistaken for an MTU blackhole.** `narc path` and `why` took one
  lost packet as a size that the path refuses, and could end in a false CRITICAL. Each
  size now gets up to three packets, and the size that failed is tried again before narc
  says "blackhole". Resizing the terminal counted as a lost packet too.
- **A gateway that ignores ping is not a dead one.** Without direct internet behind it (a
  lab, a plant, a proxy) `narc doctor` called it CRITICAL. If it answers ARP it is there,
  and what narc reports is what it could not reach beyond it.
- **An IPv6-only host is not a broken one.** `narc doctor` read the IPv4 routes only and
  called such a host CRITICAL, "no default route". It now tests the IPv6 way out.
- **A lost link is judged by what depends on it.** `narc nic`, and so `doctor`, called every
  link that had carried traffic and lost its carrier CRITICAL and blamed the cable: also
  `docker0` after its last container stopped, and the port of an undocked laptop. CRITICAL
  is now for the interface with the default route, or a host with no default route left.
  Another port is a warning; a virtual interface or idle Wi-Fi is a note. One carrier
  change is a note too, and a virtual interface that flaps is a warning, exit 1 instead of 2.
- **`narc doctor` looks for certificates where the services listen.** It asked 127.0.0.1
  only, so an expired certificate on any other address was "no TLS certificates to
  expire". A listener it could not ask is now listed as not checked, and an industrial
  port on this host is not asked. A certificate that expired less than a day ago was
  "expires in 0 days", in `doctor`, `why` and the console.
- **`narc why` notices an answer that never arrives whole.** A web server that sent its
  headers and then stalled or hung up was "healthy", exit 0. It is now a warning, exit 1.
  An answer still arriving when narc stops reading is a note.
- **A sweep that could not look no longer reports an empty network.** With few file
  descriptors allowed, common in containers, `narc subnet` found nobody and exited 0. It
  now fits the sweep into the limit. If probes still can't be sent it says so, exits 69
  and records nothing; `baseline save --sweep` and `drift` stop with the same message. A
  partial sweep no longer lists hosts as gone. `-c 0` hung and `-c -1` crashed: both are
  mistakes in the command line now, exit 64.
- **`narc conns` exits by what it found**, like `doctor`: 0, 1, or 2 for a socket leak, a
  peer that can't be reached or one that has gone away. **Can break a script:** it used to
  exit 0 over any red flag, `--json` included.
- **The database panel keeps FLAGS and SQL at 80 columns.** They were off the edge.
- **The console's title bar counts what was not checked**, in place of a plain "healthy".
- **A wrong password is explained even when it is a common word.** With `password` or
  `failed` as the password, masking it also masked the driver's own words, and narc
  showed a raw error in place of "refused the credentials".
- **An open console no longer repeats a refused database login.** Doctor re-checked
  every 30 seconds with the same wrong password from `$NARC_DSN`, enough to lock an
  account. It keeps showing the finding and logs in again when you press `r`.
- **`narc why --every` no longer repeats a refused database login** on each walk. It says
  so, and keeps walking the other layers.
- **`r` on the Doctor tab runs the checks once.** Each press also left another
  30-second loop running, so a console in use probed the network more and more often.

### Notes on behaviour that surprises people

- **A wrong command line exits 64**, never 1 or 2: an unknown flag, command or
  subcommand, a missing argument, contradicting flags. 1 and 2 are verdicts
  (`doctor`'s warnings and critical, `why`'s degraded and broken), and a cron job
  with a typo'd flag must not report a degraded network. The mistake is one line
  on stderr with a pointer to `--help`.
- **69 means narc could not do the job**: no baseline for `drift` or `compare`, no
  stored sweep for `log`, a bundle it could not write, an unreadable socket table.
  These used to exit 1 or 2, which are verdicts — a `drift` whose sweep failed
  exited like one that had found drift. Scripts that test for `drift`'s 2 need 69.
- **`narc db` exits by what it found**: 0 no red flags, 1 worth knowing, 2 when
  sessions are blocked or the database refuses the connection. It always exited 0
  before, so a script under `set -e` that ran it now stops on a red flag. With no
  connection string at all it exits 64.
- **`narc why host` with no port walks 443** when the port scan finds it open
  (else 80), so a website typed bare gets its certificate and its answer
  checked; the header says `no port named — TLS and APP speak for :443`, and
  `--json` carries `walked_port`. An expired certificate on 443 now makes
  `narc why host` exit 2. Name a port to walk anything else.
- **Colours follow the terminal's background.** On a light theme every command
  uses darker variants (the console already did); on a dark one nothing changed.
  narc asks the terminal, and falls back to `$COLORFGBG`; with neither it
  assumes dark.
- **Help goes to stdout when you ask for it** (`-h`, `--help`, `narc help <cmd>`),
  so it pipes into `less` and `grep`. Usage printed because of a mistake stays on
  stderr.

- **`CHANGED` means identity or exposure** — ports, MAC, hostname. Never
  reachability: a host that stops answering is `GONE`, a different fact.
- **`--json` records nothing by default.** Pass `--snapshot` when a scheduled run
  should build history.
- **A partial sweep is never recorded**, so the next run cannot report the
  missing hosts as `NEW`.
- **narc never acts.** No kills, no RST injection, no service restarts, and no
  writes to an industrial device — enforced by tests over the request bytes.

### Known limitations

Stated plainly, because a diagnostic tool that overstates itself is worse than
one that admits a gap:

- narc has **never been run against real industrial equipment**, failing physical
  hardware, a real address collision, or a real remote host over a network. All
  four are staged in [`docs/demo/`](docs/demo/) and those scripts say so.
- Remote collection covers `baseline save --host` only. `doctor`, `conns`, `why`
  and sweeps are local-only.
- A remote posture has listeners without an owning process or systemd unit — pid
  and cgroup attribution cannot survive a file read.
- `narc nic` walks no bond members. Wi-Fi is judged by `doctor` (signal, rate,
  retries) but its retry threshold has not been tuned on a real interference
  incident.
- `drift` does not compare certificates.
- `why` finds out what a port speaks with a `HEAD` request. A web server that ignores or drops
  `HEAD` is "not checked" on a port where narc does not expect one (it does on 80, 8080 and the
  like, and sends the `GET` there).
- `conns` finds a service that does not accept by its waiting clients: ten, or as many as fill
  its queue. With fewer it says nothing, nor for a queue of length 0.
- The captive-portal, VPN-routing and clock checks were staged (DNAT'd port 80, a
  tun device with no far end, a server's `Date` header), not met on a real hotel
  network, WireGuard split tunnel or drifted clock.
- On SQL Server, `narc db` measures an Always On replica's lag as the time since its
  last commit, so a replica of a quiet database can be flagged as lagging when it is
  not. That part has never been run against a real availability group. Sessions,
  blocking and long queries were last checked on SQL Server 2022 in June 2026.
- Linux only, by decision. See [PORTING.md](PORTING.md).

[Unreleased]: https://github.com/Andrea-Hasanllari/narc/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Andrea-Hasanllari/narc/releases/tag/v0.1.0
