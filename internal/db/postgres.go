package db

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// pgCollector reads PostgreSQL's statistics views over a single connection.
type pgCollector struct {
	conn *pgx.Conn
	opts Options
	addr string
	user string // quoted, for a GRANT
	ver  int    // server_version_num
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

	r.settleWaits(p.opts.LockWaitThreshold)
	for i := range r.Sessions {
		p.flagSession(r, &r.Sessions[i])
	}
	p.flag(r)
	return r, nil
}

func (p *pgCollector) collectMeta(ctx context.Context, r *Report) error {
	var version string
	var uptime float64
	err := p.conn.QueryRow(ctx,
		`SELECT current_setting('server_version'),
		        EXTRACT(EPOCH FROM (now() - pg_postmaster_start_time())),
		        quote_ident(current_user),
		        current_setting('server_version_num')::int`,
	).Scan(&version, &uptime, &p.user, &p.ver)
	if err != nil {
		return fmt.Errorf("server meta: %w", err)
	}
	r.Version = "PostgreSQL " + version
	r.Uptime = time.Duration(uptime * float64(time.Second))
	return nil
}

// pg_stat_activity, restricted to client backends other than ourselves.
//
// To a user without pg_read_all_stats the server returns other users' rows with
// everything but the PID and the user name masked, backend_type included, so a
// plain `backend_type = 'client backend'` drops them without a word. They are
// read here as hidden. pg_blocking_pids is not masked: a hidden session that is
// stuck behind a lock can still be reported as blocked. Nor is pg_locks, whose
// waitstart (PostgreSQL 14) says since when.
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
       pg_blocking_pids(pid),
       backend_type IS NULL,
       w.waited
FROM pg_stat_activity
LEFT JOIN (%s) w USING (pid)
WHERE pid <> pg_backend_pid()
  AND (backend_type = 'client backend' OR (backend_type IS NULL AND usename IS NOT NULL))
ORDER BY xact_start NULLS LAST, query_start NULLS LAST`

const pgWaitsSQL = `SELECT pid, EXTRACT(EPOCH FROM (clock_timestamp() - min(waitstart)))::float8 AS waited
	FROM pg_locks WHERE NOT granted GROUP BY pid`

func (p *pgCollector) collectSessions(ctx context.Context, r *Report) error {
	waits := pgWaitsSQL
	if p.ver < 140000 {
		waits = `SELECT 0 AS pid, NULL::float8 AS waited`
	}
	rows, err := p.conn.Query(ctx, fmt.Sprintf(pgSessionsSQL, waits))
	if err != nil {
		return fmt.Errorf("pg_stat_activity: %w", err)
	}
	defer rows.Close()
	blind := false
	for rows.Next() {
		var (
			s                   Session
			waitType, waitEvent string
			xactAge, queryAge   float64
			blockedBy           []int32
			hidden              bool
			waited              *float64
		)
		if err := rows.Scan(&s.PID, &s.User, &s.DB, &s.Client, &s.App, &s.State,
			&waitType, &waitEvent, &xactAge, &queryAge, &s.Query, &blockedBy, &hidden, &waited); err != nil {
			return fmt.Errorf("scan session: %w", err)
		}
		if hidden {
			blind = true
			if len(blockedBy) == 0 {
				continue // maybe a client, maybe the server's own process
			}
			s.State = "hidden"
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
		if len(blockedBy) > 0 {
			switch {
			case waited != nil:
				s.LockWait = time.Duration(*waited * float64(time.Second))
			case p.ver >= 140000:
				// The wait began or ended while the server was answering.
			case hidden:
				s.waitUnknown = true
			default:
				s.LockWait = s.QueryAge // at most this: the wait is part of the query
			}
		}
		r.Sessions = append(r.Sessions, s)
	}
	if blind {
		r.NotChecked = append(r.NotChecked, Gap{
			What:  "other users' sessions: open transactions, long queries and what they run",
			Why:   "PostgreSQL hides them from " + p.user,
			Fix:   p.grantMonitor(),
			Blind: true,
		})
	}
	return rows.Err()
}

func (p *pgCollector) grantMonitor() string { return "GRANT pg_monitor TO " + p.user + ";" }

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

// standby is what a server in recovery says about its own replay.
type standby struct {
	paused    bool
	receiving bool          // a WAL receiver is connected to the primary
	behind    int64         // bytes received and not replayed
	age       time.Duration // since the last replayed transaction was committed
}

func (p *pgCollector) readStandby(ctx context.Context) (s standby, err error) {
	var age float64
	err = p.conn.QueryRow(ctx,
		`SELECT pg_is_wal_replay_paused(),
		        EXISTS (SELECT FROM pg_stat_wal_receiver),
		        coalesce(pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()), 0)::bigint,
		        coalesce(EXTRACT(EPOCH FROM (clock_timestamp() - pg_last_xact_replay_timestamp())), 0)::float8`,
	).Scan(&s.paused, &s.receiving, &s.behind, &age)
	s.age = time.Duration(age * float64(time.Second))
	return s, err
}

// collectStandby reports this server's own replay when it is a standby. The
// primary's list of replicas is empty here, and an empty list read as healthy on
// a standby that had stopped replaying (F79).
func (p *pgCollector) collectStandby(ctx context.Context, r *Report) {
	s, err := p.readStandby(ctx)
	if err == nil && s.behind > 0 && s.age >= p.opts.ReplLagThreshold {
		// The first change after a quiet hour looks an hour late until it is
		// replayed, milliseconds later. Look again before calling it lag.
		select {
		case <-ctx.Done():
		case <-time.After(standbyRecheck):
		}
		s, err = p.readStandby(ctx)
	}
	if err != nil {
		r.NotChecked = append(r.NotChecked, refused("this standby's own replay", err, ""))
		return
	}
	r.addStandby(s, p.opts.ReplLagThreshold)
}

const standbyRecheck = 500 * time.Millisecond

// addStandby leaves LagTime unset: the age of the last replayed change is only
// the most the lag can be, and after a quiet spell it is far more than the lag.
func (r *Report) addStandby(s standby, threshold time.Duration) {
	rep := ReplicaState{App: "this standby", State: "replaying", LagBytes: max(s.behind, 0), LagBytesKnown: true}
	if s.behind > 0 && s.age >= threshold {
		r.flag(fmt.Sprintf("this standby has changes it has not replayed, and the last one it did is %s old", s.age.Round(time.Second)),
			"see what replay is waiting for: SELECT wait_event_type, wait_event FROM pg_stat_activity WHERE backend_type = 'startup';")
	}
	if s.paused {
		rep.State = "replay paused"
		r.flag("replay is paused on this standby", "unless someone paused it on purpose: SELECT pg_wal_replay_resume();")
	}
	r.Replicas = append(r.Replicas, rep)
	if !s.receiving {
		r.NotChecked = append(r.NotChecked, Gap{
			What: "whether this standby has the primary's latest changes",
			Why:  "no WAL receiver is running: it is cut off from the primary, or restores from an archive",
		})
	}
}

func (p *pgCollector) collectReplication(ctx context.Context, r *Report) error {
	var recovery bool
	if err := p.conn.QueryRow(ctx, `SELECT pg_is_in_recovery()`).Scan(&recovery); err != nil {
		return fmt.Errorf("recovery state: %w", err)
	}
	if recovery {
		p.collectStandby(ctx, r)
	}
	p.collectSlots(ctx, r, recovery)
	// A standby can feed others, and passes on what it has received before it has
	// replayed it. pg_current_wal_lsn is an error there.
	rows, err := p.conn.Query(ctx,
		`SELECT coalesce(host(client_addr),''), coalesce(application_name,''),
		        coalesce(state,''),
		        coalesce(pg_wal_lsn_diff(CASE WHEN pg_is_in_recovery()
		                 THEN greatest(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn())
		                 ELSE pg_current_wal_lsn() END, coalesce(replay_lsn, write_lsn)), 0)::bigint,
		        coalesce(EXTRACT(EPOCH FROM CASE WHEN replay_lsn IS NULL THEN write_lag ELSE replay_lag END), 0),
		        state IS NULL,
		        replay_lsn IS NULL,
		        coalesce(replay_lsn, write_lsn) IS NOT NULL
		 FROM pg_stat_replication`)
	if err != nil {
		r.NotChecked = append(r.NotChecked, refused("replication", err, ""))
		return nil
	}
	defer rows.Close()
	masked := 0
	for rows.Next() {
		var rep ReplicaState
		var lagTime float64
		var hidden, silent bool
		if err := rows.Scan(&rep.Client, &rep.App, &rep.State, &rep.LagBytes, &lagTime, &hidden, &silent, &rep.LagBytesKnown); err != nil {
			return fmt.Errorf("scan replica: %w", err)
		}
		if hidden { // its lag would read as 0
			masked++
			continue
		}
		r.addReplica(rep, time.Duration(lagTime*float64(time.Second)), silent)
	}
	if masked > 0 {
		r.NotChecked = append(r.NotChecked, Gap{
			What: fmt.Sprintf("how far behind %s %s", words.Count(masked, "replica"), words.Noun(masked, "is", "are")),
			Why:  "PostgreSQL hides it from " + p.user,
			Fix:  p.grantMonitor(),
		})
	}
	if err := rows.Err(); err != nil {
		r.NotChecked = append(r.NotChecked, refused("replication", err, ""))
	}
	return nil
}

// addReplica records one receiver of this server's changes.
//
// The measured lag counts only while there is something left to replay: it is the
// last one PostgreSQL saw, and stays on show for a while afterwards. A replica that
// had just caught up read "lagging 35s", 0 bytes behind (F87).
//
// silent: it never says what it has replayed. pg_receivewal does not, nor do some
// change-data-capture clients. Its numbers are then about what it has received,
// and the rest is a gap: 0 bytes from it is not "caught up".
func (r *Report) addReplica(rep ReplicaState, measured time.Duration, silent bool) {
	rep.LagBytes = max(rep.LagBytes, 0) // it moved on while the server was answering
	if rep.LagBytes > 0 {
		rep.LagTime = measured
	}
	r.Replicas = append(r.Replicas, rep)
	if silent {
		r.NotChecked = append(r.NotChecked, Gap{
			What: "whether " + repName(rep) + " has saved or applied what it received",
			Why:  "it does not report it; the lag shown is what it has not received yet",
		})
	}
}

// flagSession sets per-session anomaly flags.
func (p *pgCollector) flagSession(r *Report, s *Session) {
	if s.State == "idle in transaction" && s.XactAge >= p.opts.IdleTxnThreshold {
		s.Flags = append(s.Flags, "idle-in-txn")
	}
	if s.State == "idle in transaction (aborted)" {
		s.Flags = append(s.Flags, "idle-in-txn-aborted")
	}
	if r.stuck(s) {
		s.Flags = append(s.Flags, "blocked")
	} else if len(s.BlockedBy) == 0 && s.State == "active" && s.QueryAge >= p.opts.LongQueryThreshold {
		// Don't double-count a lock-waiter as a long query: its time is spent
		// waiting, not executing.
		s.Flags = append(s.Flags, "long-query")
	}
}

// flag rolls per-session and global findings into the report-level summary.
func (p *pgCollector) flag(r *Report) {
	var idle, long int
	for _, s := range r.Sessions {
		for _, f := range s.Flags {
			switch f {
			case "idle-in-txn", "idle-in-txn-aborted":
				idle++
			case "long-query":
				long++
			}
		}
	}
	if idle > 0 {
		r.Flags = append(r.Flags, fmt.Sprintf("%d idle-in-transaction", idle))
	}
	if long > 0 {
		r.Flags = append(r.Flags, words.Count(long, "long-running query", "long-running queries"))
	}
	r.flagBlocking()
	var orphans int
	for _, x := range r.Prepared {
		if x.Age >= p.opts.PreparedThreshold {
			orphans++
		}
	}
	if orphans > 0 {
		r.Flags = append(r.Flags, words.Count(orphans, "stale prepared (2PC) xact"))
	}
	for _, rep := range r.Replicas {
		if rep.LagTime >= p.opts.ReplLagThreshold {
			r.flag(fmt.Sprintf("replica %s lagging %s", repName(rep), rep.LagTime.Round(time.Second)),
				"ask the replica why: narc db pg with $NARC_DSN pointing at it says whether replay is paused or behind")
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
