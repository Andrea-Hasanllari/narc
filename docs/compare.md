# `compare` — one works, one doesn't

The most effective move in real debugging, and narc couldn't do it until now.

```bash
narc compare line3-hmi-good line3-hmi-broken
```

```
narc · compare · good vs broken
  plant-hmi-3 (2026-08-01 19:11)  ·  plant-hmi-4 (2026-08-01 19:11)

 1  + listener  tcp 0.0.0.0:48222 (mystery.service)
      only on broken
      this service runs on the second machine and not the first — an extra
      install, or a difference in configuration
```

It compares two stored **baselines**. Collect the second one over SSH without
installing anything on the target:

```bash
narc baseline save --host ops@line3-hmi-b --name line3-hmi-broken
```

One round trip through the system `ssh`, so `~/.ssh/config` aliases and
`ProxyJump` bastions work. The remote side runs only `sh`, `cat` and `printf`,
and narc parses the result with the same collectors it uses locally. A remote
posture has listeners without an owning process or unit — pid and cgroup
attribution can't survive a file read — and narc records that limitation in the
baseline rather than letting you discover it later.

The important part is what it **suppresses**: two machines are supposed to have
different MAC addresses and different lifetime error counts. Reporting those
would bury the differences that actually explain why one works — a service
running on one and not the other, a link negotiated differently, a missing
interface. Those same differences are still reported by `drift`, where they mean
something.

Exit status: **0** identical · **1** differences · **69** a baseline is missing,
or there is no difference but a part of one could not be read (listed as "not compared").
