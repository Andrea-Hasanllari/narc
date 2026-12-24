# `db` — database health one-shot

The highest-value command in a production incident: connect to a running engine,
read its system views, and surface the things that actually cause outages — idle-in-transaction
sessions, long-running queries, lock/blocking chains, orphaned 2PC prepared
transactions, and replication lag — as one report with a red-flag summary.
**Read-only:** narc inspects, it never kills a session or cancels a query.

Engines: **Postgres** (`pg`), **MySQL/MariaDB** (`mysql`), **MSSQL/SQL Server** (`mssql`).
Oracle is not supported. The connection string is driver-native; MySQL also accepts a
bare DSN and MSSQL an ADO `key=value` string.

## Giving narc the connection string

**Don't put it in the command line.** Anything in `argv` is readable by every user
on the host via `ps aux`, and your shell saves it to history. narc reads the DSN
from, in order of preference:

```bash
export NARC_DSN='postgres://user:pass@host:5432/db?sslmode=require'
narc db pg --dsn-file ~/.narc/prod.dsn      # 1. a file (chmod 600)
read -rs DSN && printf %s "$DSN" | narc db pg --dsn-file -   # 1b. stdin, no echo

narc db pg                                  # 2. $NARC_DSN

narc db pg 'postgres://…'                   # 3. argv — supported, but warns
```

narc masks the password in every message it prints, including errors that come
back from the driver with the DSN embedded.

**Use `sslmode=require`** (or stronger) against anything you don't own end to end.
`sslmode=disable` sends your credentials in plaintext; it's fine for a local
container and nowhere else.

**What narc does to the session it opens.** It's pointed at databases that are
already in trouble, so it bounds itself at the server rather than by good
intentions, as far as each server can:

- **PostgreSQL**: `application_name=narc` (so you can see it in `pg_stat_activity`),
  `statement_timeout=5s`, `lock_timeout=2s`, and `default_transaction_read_only=on`,
  so the server itself refuses any write.
- **MySQL and MariaDB**: the same limits, 5 s for a query and 2 s for a lock, and
  read-only transactions. A setting that the server does not know is left out.
- **SQL Server**: `LOCK_TIMEOUT` of 2 s. It has no time limit for a statement and no
  read-only session, so narc stops waiting by itself and sends only queries that read.

**Give narc's user the right to look.** Both servers answer a user without monitoring
rights with fewer rows, not with an error. narc then says `no verdict`, lists what it
could not check and prints the grant for it:

```sql
GRANT pg_monitor TO narc;                                 -- PostgreSQL
GRANT PROCESS ON *.* TO 'narc'@'%';                       -- MySQL, all three
GRANT SELECT, EXECUTE ON sys.* TO 'narc'@'%';
GRANT SELECT ON performance_schema.* TO 'narc'@'%';
```

**A replica that is gone** shows only if it uses a replication slot: the server lists the
replicas that are connected, and the slots of those that are not. Without a slot
PostgreSQL has nothing to say about it, and neither has narc.

**On SQL Server, don't trust the replica lag of a quiet database.** For Always On, narc
takes the time since the replica's last commit, so with nothing to commit it can say
`lagging` about a replica that has caught up. To tell, look at the queues: both at 0 is
caught up.

```sql
SELECT log_send_queue_size, redo_queue_size FROM sys.dm_hadr_database_replica_states;
```

**Examples by scenario**

**"The app is hanging — who's blocking whom right now?"**
```bash
narc db pg     # with $NARC_DSN set
```
The `blocking chains` section shows `blocker → blocked` with both queries. A session
counts as blocked once it has waited a second for its lock, the point where PostgreSQL
itself gets suspicious (`deadlock_timeout`). Shorter waits are how a busy database works:
they are counted, not reported as a fault.

**"Watch it live while I hunt the culprit."**
```bash
narc db mysql 'mysql://root:pass@db:3306/app' --watch
```

**"Only care about transactions idle longer than 10s; feed the raw data to jq."**
```bash
narc db pg "$DSN" --idle-txn 10s --json | jq '.sessions[] | select(.flags)'
```

**"Show every session, not just the flagged ones."**
```bash
narc db pg "$DSN" --all
```

## `db` flags

| Flag | Default | Meaning |
|---|---|---|
| `--json` | off | print JSON instead of a table |
| `--dsn-file` | — | read the connection string from a file (`-` for stdin) |
| `--all` | off | show every session, not just flagged ones — with `--watch`, opens the panel on that view |
| `--watch` / `-w` | off | live auto-refreshing TUI panel |
| `--interval` | 2s | refresh interval in `--watch` mode |
| `--timeout` | 10s | connect + collect timeout |
| `--idle-txn` | 60s | flag idle-in-transaction older than this |
| `--long-query` | 60s | flag queries running longer than this |
| `--repl-lag` | 30s | flag replication lag worse than this |

Exit status: **0** no red flags · **1** worth knowing · **2** sessions are blocked
right now, or the database refused the connection · **69** no verdict: the server hides
the other sessions from this user, and nothing narc could see was wrong.
