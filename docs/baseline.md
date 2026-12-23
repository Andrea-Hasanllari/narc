# `baseline` / `drift` — what changed since it worked

The single most useful question in a static network, and the one narc could not
answer before: **what is different now?**

An industrial network is the ideal case, because it doesn't move. The same forty
devices, the same open ports, the same certificates, every day for years. On a
network like that, anything new is either the fault or the cause of it — and
nobody remembers what the port list looked like eight months ago. narc does.

**Take the baseline the day the line is signed off and working.** That's the
whole trick. A baseline captured during an outage records the outage.

```bash
narc baseline save --note "line 3 HMI, commissioned"
narc baseline save --sweep 10.4.0.0/24     # also inventory the segment
```

Then, whenever something is wrong:

```console
$ narc drift
narc · drift · default   taken 34 days ago
  line 3 HMI, commissioned

 1  + listener  tcp 0.0.0.0:48222 (mystery.service)
      not listening at baseline
      something is accepting connections that wasn't when this machine was signed
      off — new software, a re-imaged device, or something nobody approved
 2  ~ link      eth0
      speed 1000 → 100 Mb/s
      the link negotiated slower than at baseline — 1000BASE-T falls back to
      100 Mb/s when a cable pair breaks, so suspect the cable before the config
 3  ↑ link      eth0
      4210 damaged frames since the baseline (34 days ago)
      frames have been arriving corrupted since commissioning — a cable,
      connector or transceiver has been degrading, not failing suddenly
```

That third line is one narc **cannot** produce any other way. [`narc nic`](nic.md)
only ever compares two samples seconds apart, so a cable that has been slowly
failing for months looks perfectly healthy to it. Against a baseline it's
obvious.

**What counts as drift**, and what deliberately doesn't:

| Reported | Not reported |
|---|---|
| a port that's listening now and wasn't (**the highest-value line**) | a host that missed a ping — that's a flap, not a change |
| a service that stopped listening | a resolver list that came back in a different order |
| a port bound to `0.0.0.0` that used to be `127.0.0.1` — same port, wholly different exposure | a counter that went *backwards* (a reboot or driver reload, not negative errors) |
| a different program answering on the same port | |
| link speed, duplex, MTU or MAC changes; error counters and link flaps accumulated since the baseline | |
| hosts appearing or vanishing on the swept segment | |

Reachability is never drift — the same rule `narc diff` uses, and the same code,
so the two can't disagree.

Sweeping is opt-in and needs a CIDR: it sends packets, and on a production or OT
segment that isn't narc's call to make unasked. If the baseline has a sweep and
the current run doesn't, `drift` says so rather than reporting every host as
vanished.

| Command | Meaning |
|---|---|
| `narc baseline save [--name x] [--note ...] [--sweep CIDR] [--force]` | record the current posture |
| `narc baseline list` / `show [name]` / `rm <name>` | manage what's stored |
| `narc drift [--baseline x] [--sweep CIDR] [--no-sweep] [--json]` | compare now against it |

Exit status: `drift` returns **0** no drift · **1** drift found · **69** no
baseline to compare against, or nothing changed but a part could not be read. [`narc bundle`](bundle.md)
includes the drift report automatically when a baseline exists, and names its
absence as a gap when it doesn't.
