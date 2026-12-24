# `conflicts` — the "it's intermittent" faults

Some failures never point at their own cause. Connections work, then don't, then
do; nothing correlates; every layer tests fine. Almost always it's one of these,
and almost nobody thinks to look:

```bash
narc conflicts
```

```
narc · conflicts · 1 neighbour   6 samples over 2s

 1  ✗ CRITICAL  10.9.9.50 is claimed by 2 different devices
      two machines are answering for the same address, so traffic goes to whichever
      replied last. The symptom is intermittent, unrepeatable loss that follows no
      pattern — connections that work, then don't, then do. It is the classic result
      of configuring a replacement device from a photograph of the old one.
      evidence: MACs 52:54:00:aa:00:01 (QEMU/KVM virtual NIC) and 52:54:00:bb:00:02
        (QEMU/KVM virtual NIC) on veth0, all within 2s
      → find both devices and change one: `ip neigh show 10.9.9.50` here, then the
        switch's MAC-address table to get the port for each. Check the DHCP server for
        a static lease that overlaps a hand-configured address — that is the usual cause
```

| Finding | What it means |
|---|---|
| **duplicate IP** | two devices answering for one address — traffic goes to whichever replied last |
| **stolen address** | something else answering for an address *this host* owns |
| **netmask disagreement** | a device on this wire using an address from another network: someone's mask is wrong, or two networks share a segment |
| **shared MAC** | one device answering for several addresses — usually a router doing proxy ARP, so it's only ever a note |

It reads the ARP cache, which holds only the devices this host has exchanged
traffic with — on a quiet laptop, just the router. A clean result says how many
neighbours it covered; sweep first (`narc subnet <CIDR>`) to check the whole
segment.

It reads the kernel ARP cache, which narc's own sweep populates. **No packets are
sent.** If the cache is empty there's nothing to check, and narc says so rather
than reporting a clean result — run `narc subnet <CIDR>` first.

**The hard part is not crying wolf.** A duplicate address looks exactly like
three legitimate things, and a tool that confuses them gets switched off:

- **VRRP / HSRP / CARP failover** moves a virtual address between routers *on
  purpose*. narc knows the reserved OUIs and reports a failover as a failover —
  without that, every redundant gateway raises a permanent false alarm.
- **A DHCP lease** moving to a new machine also changes the MAC, but slowly. A
  duplicate flaps within *seconds*, because both devices answer every ARP
  request. narc judges only what changes inside its own window, so last
  Tuesday's reassignment stays invisible.
- **A router doing proxy ARP** legitimately answers for addresses it doesn't own.

`narc doctor` runs the same checks with a shorter window and suppresses the
notes — a finding that's permanently present on every normal network is one
people learn to ignore.

| Flag | Default | Meaning |
|---|---|---|
| `--interval` | `3s` | observation window; longer catches a slower flap |
| `--samples` | `4` | ARP cache reads across the window |
| `--json` | off | machine-readable |

Exit status: **0** clean · **1** worth knowing · **2** an address conflict.
Reproduce every case with [`docs/demo/conflicts.sh`](demo/).
