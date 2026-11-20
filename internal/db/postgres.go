package db

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// pgCollector reads PostgreSQL's statistics views over a single connection.
type pgCollector struct {
	conn *pgx.Conn
	opts Options
	addr string
}

func openPostgres(ctx context.Context, conn string, opts Options) (Collector, error) {
	cfg, err := pgx.ParseConfig(conn)
	if err != nil {
		return nil, scrub(conn, fmt.Errorf("postgres conn string: %w", err))
	}
	// Harden the session in the startup packet, so it's in force before narc can
	// issue a single statement. default_transaction_read_only means the server
	// enforces read-only, not our SQL discipline.
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = map[string]string{}
	}
	cfg.RuntimeParams["application_name"] = AppName
	cfg.RuntimeParams["statement_timeout"] = millis(stmtTimeout)
	cfg.RuntimeParams["lock_timeout"] = millis(lockTimeout)
	cfg.RuntimeParams["default_transaction_read_only"] = "on"

	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, scrub(conn, fmt.Errorf("connect: %w", err))
	}
	return &pgCollector{
		conn: c,
		opts: opts,
		addr: net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))),
	}, nil
}

func (p *pgCollector) Close() error { return p.conn.Close(context.Background()) }

func (p *pgCollector) Collect(ctx context.Context) (*Report, error) {
	r := &Report{Engine: Postgres, Server: p.addr, CollectedAt: time.Now()}

	if err := p.collectMeta(ctx, r); err != nil {
		return nil, err
	}
	if err := p.collectSessions(ctx, r); err != nil {
		return nil, err
	}
	if err := p.collectBlocking(ctx, r); err != nil {
		return nil, err
	}
	if err := p.collectPrepared(ctx, r); err != nil {
		return nil, err
	}
	if err := p.collectReplication(ctx, r); err != nil {
		return nil, err
	}

	p.flag(r)
	return r, nil
}

func (p *pgCollector) collectMeta(ctx context.Context, r *Report) error {
	var version string
	var uptime float64
	err := p.conn.QueryRow(ctx,
		`SELECT current_setting('server_version'),
		        EXTRACT(EPOCH FROM (now() - pg_postmaster_start_time()))`,
	).Scan(&version, &uptime)
	if err != nil {
		return fmt.Errorf("server meta: %w", err)
	}
	r.Version = "PostgreSQL " + version
	r.Uptime = time.Duration(uptime * float64(time.Second))
	return nil
}

// pg_stat_activity, restricted to client backends other than ourselves.
const pgSessionsSQL = `
SELECT pid,
       coalesce(usename, ''),
       coalesce(datname, ''),
       coalesce(host(client_addr), ''),
       coalesce(application_name, ''),
       coalesce(state, ''),
       coalesce(wait_event_type, ''),
       coalesce(wait_event, ''),
       coalesce(EXTRACT(EPOCH FROM (now() - xact_start)), 0),
       coalesce(EXTRACT(EPOCH FROM (now() - query_start)), 0),
       coalesce(query, ''),
       pg_blocking_pids(pid)
FROM pg_stat_activity
WHERE pid <> pg_backend_pid()
  AND backend_type = 'client backend'
ORDER BY xact_start NULLS LAST, query_start NULLS LAST`

func (p *pgCollector) collectSessions(ctx context.Context, r *Report) error {
	rows, err := p.conn.Query(ctx, pgSessionsSQL)
	if err != nil {
		return fmt.Errorf("pg_stat_activity: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			s                   Session
			waitType, waitEvent string
			xactAge, queryAge   float64
			blockedBy           []int32
		)
		if err := rows.Scan(&s.PID, &s.User, &s.DB, &s.Client, &s.App, &s.State,
			&waitType, &waitEvent, &xactAge, &queryAge, &s.Query, &blockedBy); err != nil {
			return fmt.Errorf("scan session: %w", err)
		}
		if waitType != "" {
			s.Wait = waitType + ":" + waitEvent
		}
		s.XactAge = time.Duration(xactAge * float64(time.Second))
		s.QueryAge = time.Duration(queryAge * float64(time.Second))
		s.Query = truncQuery(s.Query, 120)
		for _, b := range blockedBy {
			s.BlockedBy = append(s.BlockedBy, int(b))
		}
		p.flagSession(&s)
		r.Sessions = append(r.Sessions, s)
	}
	return rows.Err()
}

// collectBlocking turns the per-session blocked_by lists into edges, enriching
// each with the blocker's and blocked session's query text.
//
// This is ⑱, and the interesting half is the blockers that aren't in r.Sessions
// at all. That list is deliberately restricted to `backend_type = 'client
// backend'` — the sessions a human can act on — but pg_blocking_pids() has no
// such restriction, so an autovacuum worker, a parallel worker or a logical
// replication apply worker can hold the lock everyone is queued behind. Those
// used to come out as an edge with an empty holder line: narc naming a PID as
// the culprit and then having nothing to say about it, which reads as a bug in
// narc rather than as the answer. The whole value of this section is telling
// you what to go look at, and "autovacuum is vacuuming the table you're trying
// to ALTER" is a *better* answer than any client backend would have been —
// it's also the one where killing the blocker is the wrong move.
//
// So unresolved blockers get a second, unrestricted lookup, and BlockerType
// carries what kind of thing it turned out to be. A PID that has vanished
// between the two queries is reported as gone rather than left blank; locks are
// released on exit, so that edge is already stale and saying so is the honest
// answer.
func (p *pgCollector) collectBlocking(ctx context.Context, r *Report) error {
	byPID := map[int]Session{}
	for _, s := range r.Sessions {
		byPID[s.PID] = s
	}

	// Blocker PIDs the session query never returned, deduplicated.
	var missing []int32
	seen := map[int]bool{}
	for _, s := range r.Sessions {
		for _, blocker := range s.BlockedBy {
			if _, ok := byPID[blocker]; ok || seen[blocker] {
				continue
			}
			seen[blocker] = true
			missing = append(missing, int32(blocker))
		}
	}

	type backend struct{ kind, query string }
	extra := map[int]backend{}
	if len(missing) > 0 {
		rows, err := p.conn.Query(ctx,
			`SELECT pid, coalesce(backend_type,''), coalesce(query,'')
			 FROM pg_stat_activity WHERE pid = ANY($1)`, missing)
		if err != nil {
			return fmt.Errorf("blocking backend lookup: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var pid int32
			var b backend
			if err := rows.Scan(&pid, &b.kind, &b.query); err != nil {
				return fmt.Errorf("scan blocking backend: %w", err)
			}
			b.query = truncQuery(b.query, 120)
			extra[int(pid)] = b
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}

	for _, s := range r.Sessions {
		for _, blocker := range s.BlockedBy {
			chain := BlockingChain{
				BlockerPID: blocker,
				BlockedPID: s.PID,
				Blocked:    s.Query,
			}
			switch b, isSession := byPID[blocker]; {
			case isSession:
				chain.Blocker = b.Query
				chain.BlockerType = "client backend"
			case seen[blocker]:
				if e, found := extra[blocker]; found {
					chain.Blocker, chain.BlockerType = e.query, e.kind
				} else {
					chain.BlockerType = "gone" // exited between the two queries
				}
			}
			r.Blocking = append(r.Blocking, chain)
		}
	}
	return nil
}

func (p *pgCollector) collectPrepared(ctx context.Context, r *Report) error {
	rows, err := p.conn.Query(ctx,
		`SELECT gid, coalesce(owner,''), coalesce(database,''),
		        EXTRACT(EPOCH FROM (now() - prepared))
		 FROM pg_prepared_xacts ORDER BY prepared`)
	if err != nil {
		return fmt.Errorf("pg_prepared_xacts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var x PreparedXact
		var age float64
		if err := rows.Scan(&x.GID, &x.Owner, &x.DB, &age); err != nil {
			return fmt.Errorf("scan prepared: %w", err)
		}
		x.Age = time.Duration(age * float64(time.Second))
		r.Prepared = append(r.Prepared, x)
	}
	return rows.Err()
}

func (p *pgCollector) collectReplication(ctx context.Context, r *Report) error {
	rows, err := p.conn.Query(ctx,
		`SELECT coalesce(host(client_addr),''), coalesce(application_name,''),
		        coalesce(state,''),
		        coalesce(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn), 0)::bigint,
		        coalesce(EXTRACT(EPOCH FROM replay_lag), 0)
		 FROM pg_stat_replication`)
	if err != nil {
		// Not a primary, or no replication privilege: not fatal.
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var rep ReplicaState
		var lagTime float64
		if err := rows.Scan(&rep.Client, &rep.App, &rep.State, &rep.LagBytes, &lagTime); err != nil {
			return fmt.Errorf("scan replica: %w", err)
		}
		rep.LagTime = time.Duration(lagTime * float64(time.Second))
		r.Replicas = append(r.Replicas, rep)
	}
	return rows.Err()
}

// flagSession sets per-session anomaly flags.
func (p *pgCollector) flagSession(s *Session) {
	if s.State == "idle in transaction" && s.XactAge >= p.opts.IdleTxnThreshold {
		s.Flags = append(s.Flags, "idle-in-txn")
	}
	if s.State == "idle in transaction (aborted)" {
		s.Flags = append(s.Flags, "idle-in-txn-aborted")
	}
	if len(s.BlockedBy) > 0 {
		s.Flags = append(s.Flags, "blocked")
	} else if s.State == "active" && s.QueryAge >= p.opts.LongQueryThreshold {
		// Don't double-count a lock-waiter as a long query: its time is spent
		// waiting, not executing.
		s.Flags = append(s.Flags, "long-query")
	}
}

// flag rolls per-session and global findings into the report-level summary.
func (p *pgCollector) flag(r *Report) {
	var idle, long, blocked int
	for _, s := range r.Sessions {
		for _, f := range s.Flags {
			switch f {
			case "idle-in-txn", "idle-in-txn-aborted":
				idle++
			case "long-query":
				long++
			case "blocked":
				blocked++
			}
		}
	}
	if idle > 0 {
		r.Flags = append(r.Flags, fmt.Sprintf("%d idle-in-transaction", idle))
	}
	if long > 0 {
		r.Flags = append(r.Flags, fmt.Sprintf("%d long-running quer%s", long, plural(long, "y", "ies")))
	}
	if len(r.Blocking) > 0 {
		r.Flags = append(r.Flags, fmt.Sprintf("%d blocking edge%s (%d session%s waiting)",
			len(r.Blocking), plural(len(r.Blocking), "", "s"), blocked, plural(blocked, "", "s")))
	}
	var orphans int
	for _, x := range r.Prepared {
		if x.Age >= p.opts.PreparedThreshold {
			orphans++
		}
	}
	if orphans > 0 {
		r.Flags = append(r.Flags, fmt.Sprintf("%d stale prepared (2PC) xact%s", orphans, plural(orphans, "", "s")))
	}
	for _, rep := range r.Replicas {
		if rep.LagTime >= p.opts.ReplLagThreshold {
			r.Flags = append(r.Flags, fmt.Sprintf("replica %s lagging %s", repName(rep), rep.LagTime.Round(time.Second)))
		}
	}
}

func repName(r ReplicaState) string {
	if r.App != "" {
		return r.App
	}
	if r.Client != "" {
		return r.Client
	}
	return "(unknown)"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
