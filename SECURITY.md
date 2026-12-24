# Security

## Report a security problem

Please do not open a public issue for it. Report it privately on GitHub:
[Report a vulnerability](https://github.com/Andrea-Hasanllari/narc/security/advisories/new).
You need a GitHub account. Only you and the maintainer can read the report.

Say which version you ran (`narc version`), what you did, and what happened.
A way to repeat it helps most. Before you send output, take out passwords,
hardware addresses and names from your network.

One person maintains narc, so no answer time is promised.

## Which versions get fixes

The latest release. Fixes are not carried back to older ones.

## What counts

narc reads answers from machines that nobody has to trust, and prints commands
that people paste. These are security problems:

- something on the network makes narc crash, hang or use up memory;
- text from a server, a hostname or a certificate reaches your terminal as
  control characters, or ends up in a command that narc tells you to run;
- a password from a DSN shows up in output, in JSON or in a saved snapshot;
- narc changes something on the host, on a device or in a database;
- narc sends something that its documentation does not mention;
- the install script accepts a download that does not match its checksum.

A wrong diagnosis without any of these is a bug, and a serious one here. Open an
[issue](https://github.com/Andrea-Hasanllari/narc/issues) for it.
