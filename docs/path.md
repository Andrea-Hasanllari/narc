# `path` — what's between here and there

```bash
narc path db-prod.corp.lan
```

Three things no other narc command can see: where packets actually go, the
**real** path MTU, and whether the resolvers agree about where the target is.
No root — narc uses Linux's unprivileged ICMP and ICMPv6 sockets. A name is
walked over the family this host's applications try first (IPv6 when there is a
route for it), the same path `narc why` walks; `-4` / `-6` pick the other.

```console
$ narc path 8.8.8.8
narc · path · 8.8.8.8   884ms

  1     1.81ms  _gateway (192.168.1.254)
  2     6.07ms  198.51.100.32
  3          —  * no answer
  4     6.33ms  172.253.72.111
  5     6.24ms  108.170.233.57
  6 ✓   5.48ms  dns.google (8.8.8.8)

* a router that doesn't answer probes — common, and harmless when the hops after
  it do

✓ MTU   carries the full 1500-byte interface MTU
```

## The MTU blackhole

This is why the command exists. A link with a smaller MTU whose ICMP
"fragmentation needed" is filtered lets the TCP handshake complete and then
swallows every full-size segment. **The connection opens and then hangs**, while
every other layer — ping, port, TLS, the application — reports perfect health.

```console
$ narc path 10.99.1.2
narc · path · 10.99.1.2   2.7s

  1      126µs  10.99.0.2
  2 ✓     49µs  10.99.1.2

⚠ MTU   pings above 1284 bytes vanish and nothing reports why (interface MTU is
        1500): either the path drops large packets and an ICMP 'fragmentation
        needed' is filtered, or something drops large pings only
      → copy a large file to it and back over TCP; if that arrives, only pings
        are dropped and nothing is wrong; if it hangs, clamp MSS to the path:
        iptables -t mangle -A FORWARD -p tcp --syn -j TCPMSS --set-mss 1244 (or
        find the hop filtering ICMP type 3 code 4)
```

Over IPv6 the missing message is "packet too big" (ICMPv6 type 2), and since IPv6
routers never fragment, filtering it breaks every full-size packet. narc says so
and names `ip6tables`, with an MSS 20 bytes smaller for the longer header.

narc is careful about that word, because a false blackhole would send you hunting
a firewall that doesn't exist. Vanishing pings are one sign, not proof: many hosts
and firewalls drop only large pings, and then nothing is wrong. So `narc path` warns,
exit 1, and says how to tell the two apart. `narc why` connects over TCP as well. When
a web answer stalls there and the kernel holds data behind a gap, small packets
arrived and full-size ones did not: that proves the blackhole, exit 2. A service that
is only silent may as well be stuck behind a firewall that drops large pings, so `why`
names both causes and how to tell them apart, exit 1.

Two more things are not a blackhole:

- **A signalled smaller MTU is not a blackhole.** If a hop sends "fragmentation
  needed", PMTU discovery is working — normal on tunnels and PPPoE — and narc
  reports the smaller MTU as a fact rather than a fault.
- **A local refusal is not path loss.** If this host's own kernel declines to
  send a probe, narc never tested the path and says so instead of blaming it.
  (Loopback advertises a 65536 MTU — one byte more than an IP packet can hold —
  which made an earlier version call every loopback target a blackhole.)

Reproduce the real thing with [`docs/demo/mtuhole.sh`](demo/), which stages
one in a private namespace with no root.

`narc why` runs this probe too, so a blackholed path is named as one instead of
being mistaken for a slow or stuck server.

## Resolver disagreement

Every configured nameserver is asked where the target is, in parallel. When they
answer differently — split-horizon DNS, a stale cache — everything is up and
half your clients still can't find the service. Resolvers that don't answer are
excluded rather than counted as disagreement.

## `path` flags

| Flag | Default | Meaning |
|---|---|---|
| `-4` / `-6` | the family applications use | walk the name's IPv4 / IPv6 address |
| `--json` | off | machine-readable report |
| `--max-hops` | 30 | stop after this many hops |
| `--probe-timeout` | 800ms | per-hop wait |
| `--no-resolve` | off | don't reverse-DNS the hops |
| `--no-mtu` | off | skip the path-MTU probe |
| `--no-hops` | off | probe MTU only |

Exit status: **0** clean · **1** worth knowing · **2** the path is broken ·
**69** narc could not look, for example because the name does not resolve.
