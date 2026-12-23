# Recording the demo GIF

`docs/narc-doctor.gif` is a real recording. The CLOSE_WAIT pileup it shows is a
genuine one created by `leak.py`, measured against the machine's actual interface,
route and resolvers. Nothing is mocked, and no frame is hand-edited.

```bash
./docs/demo/record.sh
```

Requires only **podman** — the toolchain (vhs, ttyd, ffmpeg, Chromium, fonts) all
lives in a throwaway image built from `Containerfile`.

## Files

| File | Purpose |
|---|---|
| `record.sh` | builds the image and runs the recording |
| `Containerfile` | the recording toolchain |
| `doctor.tape` | the [vhs](https://github.com/charmbracelet/vhs) script: what gets typed, and the timing |
| `leak.py` | creates a real socket leak — **server side** — for `narc doctor` and `narc conns` to find |
| `leakto.py` | creates a real socket leak — **client side**, toward a peer — for `narc why`'s `SELF` row |
| `lab.sh` | **the whole lab** — databases, expired certificates, leaks; see [LAB.md](LAB.md) |
| `tlsserve.py` | serves TLS with a given certificate, so narc has a real handshake to inspect |
| `mtuhole.sh` | stages a real PMTU blackhole in a private namespace and runs a command inside it |
| `ptyhold.py` | runs any command under a pty and holds it open — not used by the recording, but the only way to observe narc's `--watch` panels |
| `evilmdns.py` | a **hostile** mDNS responder — the reproducer for ⑳, the cyclic-compression-pointer hang |
| `evilbanner.py` | a **hostile** listener whose banner is an escape sequence — the reproducer for ㉑ |
| `nicfault.sh` | stages physical-layer faults on veth pairs in a private namespace — `healthy`, `flap`, `lost`, `unused`, `doctor` — for `narc nic` |
| `conflicts.sh` | stages address conflicts in the ARP cache — `clean`, `duplicate`, `vrrp`, `netmask`, `stolen` — for `narc conflicts` |
| `deadpeer.sh` | a genuinely half-open TCP connection (`dead`), and the idle pooled one that must not be flagged (`idle`) |
| `fakeplc.py` | a stand-in PLC speaking Modbus/TCP, EtherNet/IP and OPC UA, healthy or faulted, for `narc ot` |
| `fdhog.py` | holds N open fds or bound sockets, to measure `conns`'s process walk and table read |
| `no-netlink.json` | a seccomp profile that makes netlink fail, so `conns`'s `/proc/net` fallback runs for real |

These exist to put narc into a *real* state worth measuring, rather than a mock.

The last two are a different kind of staging from the rest: they don't simulate a
sick network, they simulate a **malicious one**. narc parses bytes chosen by the
hosts it scans, so the interesting question is not only "does it read a healthy
reply correctly" but "what does a host get to do to narc by answering badly".
Both are regression reproducers — run them against a binary built before
2026-07-31 and it hangs, or prints the attacker's escape codes into your
terminal.

**Start with [LAB.md](LAB.md)** — `lab.sh up` stages everything at once and
`lab.sh scenarios` prints the tour. The individual generators below are what it
drives, and are worth knowing about if you want one failure on its own.

The two leak generators are mirrors of each other, and which one you want depends
on which side of the connection the bug is. `leak.py` never `close()`s accepted
sockets, so the pile-up is on the *server*: that's what `conns` and `doctor`
report. `leakto.py` has the server close immediately and the clients hold on, so
the stuck sockets carry the peer as their **remote** address — which is what
`narc why <host:port>` correlates on, and the failure its `SELF` row exists for:
the far end perfectly healthy, this host still broken against it.

```bash
docs/demo/leak.py 15 30 &            # → narc doctor: CRITICAL, exit 2
docs/demo/leakto.py 30 30            # prints a port; → narc why 127.0.0.1:<port>
docs/demo/mtuhole.sh ./narc path 10.99.1.2        # → large pings vanish, exit 1
docs/demo/mtuhole.sh ./narc why 10.99.1.2:8080    # → L3 broken, MTU blackhole, exit 2
HOLD=9 docs/demo/ptyhold.py ./narc db pg --watch --interval 1s
```

`mtuhole.sh` is the reproduction for the failure `narc path` exists to find, and
the **topology is the whole point**. The first attempt used two namespaces joined
by a veth pair with mismatched MTUs. It looked right and was wrong: the sender's
kernel knows its peer's MTU, so it refused the oversized sends locally with
`ENOBUFS`, nothing ever reached the network, and the "blackhole" was a purely
local fact. narc detected it — for the wrong reason.

A genuine blackhole is **remote**: the sending host has no idea, its packets
leave happily, and they die out of sight. So the staging is three namespaces with
the drop in the middle one:

```
A (10.99.0.1) ──1500── R (drops all over 1284 bytes) ──1500── B (10.99.1.2)
```

The second attempt narrowed B's own link to 1280. Large pings vanished, but TCP did
not suffer: B announces that size when a connection opens, so every segment fits.
narc called it a blackhole, and was wrong. Now all links are 1500 and R drops what is
too large with `nft`, for every protocol and in both directions, without telling
anyone. Verified with `curl`: a small page arrives, a large one stops at 0 bytes.

`unshare -Urn` supplies a user namespace owning a fresh network namespace, so
none of this needs root. Three traps worth not rediscovering: `ping_group_range`
inside a user namespace only accepts gids actually mapped into it, so it must be
`0 0` and not the usual wide range; a backgrounded `sleep` holding a namespace
must have its stdout redirected or the command substitution capturing its pid
blocks until it exits; and the far end needs something listening before
`narc why` will reach past L4.

`ptyhold.py` earns its place next to the recording tooling because narc's
`--watch` panels are Bubble Tea programs that exit immediately without a
controlling terminal, so backgrounding them with stdout redirected tells you
nothing. It also **answers the terminal queries Bubble Tea sends on startup**
(OSC 11 background colour, CSI 6n cursor position): a bare pty is not an
emulator, nothing replies, and every panel blocked for five seconds before
painting — which looks exactly like narc hanging on a timeout. First frame:
5.02s → 0.02s. Don't remove those replies.

## The non-obvious parts

Four things had to be right, and each produced a wrong recording first:

**Chromium must not run as root.** vhs renders the terminal in headless Chromium
via go-rod. Chromium refuses to start as root without `--no-sandbox`, and vhs has
no flag to pass it. `--userns=keep-id` runs the container as a normal user, which
sidesteps it entirely and also grants write access to the bind mount.

**go-rod downloads its own Chromium.** It fetches a pinned build to a
deterministic path under `$HOME`. Pre-placing a wrapper script there makes rod
find a browser already present, skip the download, and use the distro's
`headless_shell` — which has its shared libraries correctly installed, unlike the
downloaded one (`libnss3.so` is missing otherwise).

**`--network=host` is load-bearing, not a convenience.** With podman's default
rootless networking, pasta copies the host's addresses into the container while
the netns cannot actually reach them. narc then reads the host's default route
from `/proc/net/route`, fails to ping it, and reports the gateway as down —
correct from inside that namespace, and useless as a demo. Sharing the real
netns makes narc's view match reality.

**The image needs `ncurses` and fonts.** Without `clear`, the hidden setup
commands stay on screen and end up in the recording. Without a font containing
`✓ ⚠ → ·`, narc's output renders as empty boxes.

## A note on what this exercised

Building this recording found two real bugs in narc, both of the same shape:
`narc caps` reporting ICMP as unavailable while `narc doctor` measured real
gateway RTT on the same host. Capability detection was reasoning from `euid` and
from `net.ipv4.ping_group_range`, and both are wrong inside a container — root
there holds only a namespaced `CAP_NET_RAW`, and `/proc/sys` can report a range
unrelated to the netns the socket will use.

Capability detection now decides by *sending a probe*. If you change how narc
detects capabilities, re-record: driving the real binary in an unusual
environment is the cheapest integration test in this repo.
