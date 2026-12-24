# `nic` — the layer underneath all the others

Every other narc command sits on top of the physical layer and none of them can
see it. `narc why` walks DNS → L3 → L4 → TLS → APP → DEP and blames the first
broken layer — but its first layer is DNS. A crushed cable, a corroded
connector, a run of unshielded copper beside a motor drive, a port that
negotiated half-duplex: all of them report as **healthy at every layer narc
looks at**, because the frames that survive are perfectly good frames. narc then
blames something upstream.

```bash
narc nic
```

```
narc · nic · fedora   sampled over 1s

IFACE        STATE      SPEED       DUPLEX     MTU   RX ERR   TX ERR
veth0        no link    10000 Mb/s  full      1500        0        0
veth1        admin-down —           —         1500        0        0

 1  ✗ CRITICAL  veth0 is up but has no link, and it had one before
      this host's default route goes through it, and nothing that is attached to it has a link.
      evidence: admin_up=true carrier=false oper=lowerlayerdown rx_packets=6 carrier_changes=3 default_route=true
      → see what should be attached and is down: ip -d link show veth0; for a bridge or a bond also: ip link show master veth0
```

On a Wi-Fi interface SPEED is the radio's negotiated rate (`390 Mb/s`) and a
SIGNAL column appears (`-66 dBm`); a radio has no duplex. `doctor`'s Wi-Fi check
judges both.

What it names:

| Finding | What it means | Why it's hard to spot otherwise |
|---|---|---|
| **wire errors** | CRC / frame / length errors — damaged cable, connector, transceiver, or electrical interference | TCP retransmits around them, so the app sees latency and stalls, never errors |
| **duplex mismatch** | late collisions, which cannot happen on a correctly negotiated link | works fine while idle, collapses under load — routinely misfiled as a software problem |
| **host drops** | frames arrived intact and *this machine* lost them: ring buffer or CPU | same symptom as a wire error, completely different fix |
| **unclaimed frames** (a note) | only `rx_dropped` or `rx_nohandler` rose | mostly frames nothing here listens for, such as a switch's LLDP; the note says how to rule out a CPU that can't keep up |
| **link flap** | the link changed state twice or more while narc watched | each flap resets the switch's MAC table and drops every session through it |
| **lost link** | up, no carrier, and it had carried traffic or the default route goes through it | critical when the host's default route goes through it or no default route is left; a warning on any other port, because an undocked laptop looks the same |

A bridge, a veth or a bond has no cable, so narc doesn't tell you to follow one: a
virtual interface without a link is a note, unless the default route goes through it.

**Two rules make the output worth reading.**

*Slopes, not totals.* 4 million CRC errors accumulated over 400 days is noise;
200 in the last ten seconds is the fault. narc samples twice and judges the
change — so a counter left over from a cable someone already replaced stays
quiet. Totals are shown as context, never as the finding. This is why the
command takes a couple of seconds; `--interval 0` gives you lifetime totals and
says plainly that it can no longer tell the two apart.

*Corroborate before escalating.* Half-duplex on its own may be deliberate on old
equipment, so it's a warning. Half-duplex **with late collisions** is a
mismatch — a late collision is by definition detected after the slot time, which
is the wire telling you the two ends disagree — so that's critical. Likewise, a
100 Mb/s link is only ever a note: narc cannot know what the port is *supposed*
to run at, and 100 Mb/s is correct for a great deal of industrial equipment.

No root needed — everything is a small text file under `/sys/class/net`, and no
packets are sent. `narc doctor` runs the same checks with a shorter window and
surfaces anything critical on its front page.

| Flag | Default | Meaning |
|---|---|---|
| `--interval` | `2s` | window between the two samples; a longer one catches intermittent faults. `0` = lifetime totals only |
| `--all` | off | include loopback and virtual interfaces |
| `--json` | off | machine-readable, with every counter and the evidence per finding |

Exit status: **0** clean · **1** worth knowing · **2** a physical fault.

Reproduce all of it with [`docs/demo/nicfault.sh`](demo/), which stages real
link faults in a rootless namespace — `healthy`, `flap`, `lost`, `unused`,
`doctor`.
