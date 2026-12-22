# The console — `narc` on its own

```bash
narc            # on a terminal; `narc ui` is the same
```

Every command below also runs on its own, but most of the time you want them
together. The console opens on **Doctor**, which re-runs on an interval
(`--every`, default 30s) and logs each finding the moment it appears or clears —
leave it open on a screen to catch the fault that comes and goes.

| Key | |
|---|---|
| `1` `2` `3` `4` `5` / `tab` | **Doctor** · **Hosts** (sweeps the local subnet when first opened) · **Conns** (one row per app) · **Path** · **DB** (the database in `$NARC_DSN`) |
| `y` | `why` — walk every layer to the host or connection under the cursor, in an overlay (`r` re-walks, `esc` closes) |
| `h` | hops — open the live Path tab on it: every hop re-walked each second, per-hop loss and latency, and the MTU verdict |
| `?` | every key the console answers (on Hosts and Conns, that tab's own list) |
| `q` / `ctrl+c` | quit |

The **DB** tab is [`db --watch`](db.md) on the database
`$NARC_DSN` names. It connects when you first open it, reads only while it is on
screen, and does not retry a failed connection by itself (`r` does). Doctor stops
logging in too once the database has refused the user or password: a console left
open must not be the reason an account is locked.

Inside a tab its own keys still work: the Hosts keys are under
[Keys](subnet.md#keys-tui), the Conns keys under [`--watch` panels](#keys---watch-panels).
Piped or redirected, bare `narc` prints the usage instead and exits 64 (a usage
error), so a script never starts a full-screen program by accident.

## Keys (`--watch` panels)

Both `db --watch` and `conns --watch` share the same keys:

| Key | Action |
|---|---|
| `q` / `ctrl+c` | quit |
| `a` | toggle flagged-only ↔ all |
| `p` | pause / resume refreshing |
| `r` | refresh now |
| `↑` `↓` / `k` `j` | scroll |
