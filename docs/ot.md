# `ot` — ask a PLC what's wrong

"Port 502 is open" tells you nothing you didn't know. This tells you something:

```console
$ narc ot 10.4.0.10 --yes
narc · ot   3 exchanges, read-only

⚠ 10.4.0.10:502          modbus
    exception 0x0B — gateway target device failed to respond — the gateway is
    up, the device behind it is not
✓ 10.4.0.10:44818        ethernet-ip
    1756-EN2T/D
```

That first line is a diagnosis: the network is fine, the gateway is fine, and
the device *behind* the gateway is the problem. No general-purpose tool says it.

Protocols: **Modbus/TCP** (502), **EtherNet/IP** (44818), **OPC UA** (4840).

> ⚠️ **This speaks industrial protocols to plant equipment**, and it's the only
> narc command that does. The safeguards are the design, not a disclaimer:
>
> - **Read-only requests only** — Modbus *Read Device Identification*,
>   EtherNet/IP *ListIdentity*, OPC UA transport *HELLO*. Each is defined by its
>   own protocol as having no side effects. **There is no code path that writes
>   a coil, register, tag or variable**, and the request builders take no
>   arguments, so nothing you pass can become bytes on the wire. Both rules are
>   enforced by tests over the actual bytes, not by comments.
> - **One connection, one request, one reply, close.** A device with a
>   single-session limit gets its session straight back.
> - **`--yes` required**, paced between exchanges, and **`narc doctor` has no
>   path to it** — doctor takes no arguments and must stay safe to run blind.
> - A port narc has no read-only probe for is **refused**, never guessed at.
>
> Some PLCs still have small connection tables or firmware that faults on
> unexpected input, and a diagnostic tool that stops a production line has done
> more damage than the fault it was chasing. **narc has never been run against
> real industrial equipment.** If you don't know the devices tolerate this, ask
> the controls engineer before you run it, not after.

Try it against a stand-in first: [`docs/demo/fakeplc.py`](demo/) speaks all
three protocols and can be told to answer with a fault, stay mute, or serve
something else entirely.

| Flag | Default | Meaning |
|---|---|---|
| `--yes` | — | required: you have authorisation to probe this equipment |
| `--ports` | every industrial protocol narc knows | which to speak to |
| `--pace` | 200ms | minimum gap between devices |
| `--timeout` | 2s | per-device budget |
| `--json` | off | machine-readable |
