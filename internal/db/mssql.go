package db

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"time"

	_ "github.com/microsoft/go-mssqldb"

	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// msCollector reads SQL Server's dynamic management views (DMVs) over a single
// connection. Read-only.
type msCollector struct {
	db   *sql.DB
	opts Options
	addr string
}

func openMSSQL(ctx context.Context, conn string, opts Options) (Collector, error) {
	d, err := sql.Open("sqlserver", conn)
	if err != nil {
		return nil, scrub(conn, fmt.Errorf("mssql open: %w", err))
	}
	// One connection, so the LOCK_TIMEOUT below applies to every query narc runs.
	d.SetMaxOpenConns(1)
	if err := d.PingContext(ctx); err != nil {
		d.Close()
		return nil, scrub(conn, fmt.Errorf("connect: %w", err))
	}
	// SQL Server has no per-session statement timeout — the collect context
	// bounds that instead. LOCK_TIMEOUT (ms) keeps a DMV read from queueing
	// behind DDL. Best-effort, as with MySQL.
	_, _ = d.ExecContext(ctx, "SET LOCK_TIMEOUT "+millis(lockTimeout))
	return &msCollector{db: d, opts: opts, addr: mssqlAddr(conn)}, nil
}

// mssqlAddr best-effort extracts host:port for display from either a
// sqlserver:// URL or an ADO-style key=value connection string.
func mssqlAddr(conn string) string {
	if strings.Contains(conn, "://") {
		if u, err := url.Parse(conn); err == nil {
			host := u.Hostname()
			port := u.Port()
			if port == "" {
				port = "1433"
			}
			return host + ":" + port
		}
	}
	host, port := "", "1433"
	for _, part := range strings.Split(conn, ";") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(kv[0])) {
		case "server", "data source", "address", "addr", "network address":
			v := strings.TrimSpace(kv[1])
			if i := strings.LastIndex(v, ","); i >= 0 { // server=host,port
				host, port = v[:i], v[i+1:]
			} else {
				host = v
			}
		case "port":
			port = strings.TrimSpace(kv[1])
		}
	}
	return host + ":" + port
}

func (m *msCollector) Close() error { return m.db.Close() }

func (m *msCollector) Collect(ctx context.Context) (*Report, error) {
	r := &Report{Engine: MSSQL, Server: m.addr, CollectedAt: time.Now()}

	if err := m.collectMeta(ctx, r); err != nil {
		return nil, err
	}
	if err := m.collectSessions(ctx, r); err != nil {
		return nil, err
	}
	m.collectBlocking(r)
	r.settleWaits(m.opts.LockWaitThreshold)
	m.flagSessions(r)
	m.collectPrepared(ctx, r)    // best-effort (in-doubt distributed txns)
	m.collectReplication(ctx, r) // best-effort (Always On AG only)

	m.flag(r)
	return r, nil
}

func (m *msCollector) collectMeta(ctx context.Context, r *Report) error {
	var version string
	if err := m.db.QueryRowContext(ctx, `SELECT @@VERSION`).Scan(&version); err != nil {
		return fmt.Errorf("server version: %w", err)
	}
	// @@VERSION is a multi-line banner; keep the first line.
	if i := strings.IndexAny(version, "\r\n"); i >= 0 {
		version = version[:i]
	}
	r.Version = strings.TrimSpace(version)

	var uptime int64
	if err := m.db.QueryRowContext(ctx,
		`SELECT DATEDIFF(SECOND, sqlserver_start_time, GETDATE()) FROM sys.dm_os_sys_info`).
		Scan(&uptime); err == nil {
		r.Uptime = time.Duration(uptime) * time.Second
	}
	return nil
}

// msSessionsSQL joins the session list with its active request (if any) and the
// active transaction view, so we can tell an idle connection apart from one
// holding an open transaction and know that transaction's age. total_elapsed_time
// is milliseconds; xact age is computed in seconds.
const msSessionsSQL = `
SELECT s.session_id,
       COALESCE(s.login_name, ''),
       COALESCE(s.host_name, ''),
       COALESCE(DB_NAME(s.database_id), ''),
       COALESCE(s.program_name, ''),
       COALESCE(s.status, ''),
       s.open_transaction_count,
       COALESCE(r.status, ''),
       COALESCE(r.command, ''),
       COALESCE(r.wait_type, ''),
       COALESCE(r.blocking_session_id, 0),
       COALESCE(r.wait_time, 0),
       COALESCE(r.total_elapsed_time, 0),
       COALESCE(DATEDIFF(SECOND, at.transaction_begin_time, GETDATE()), 0),
       COALESCE(t.text, '')
FROM sys.dm_exec_sessions s
LEFT JOIN sys.dm_exec_requests r ON r.session_id = s.session_id
LEFT JOIN sys.dm_tran_session_transactions st ON st.session_id = s.session_id
LEFT JOIN sys.dm_tran_active_transactions at ON at.transaction_id = st.transaction_id
OUTER APPLY sys.dm_exec_sql_text(r.sql_handle) t
WHERE s.is_user_process = 1
  AND s.session_id <> @@SPID
ORDER BY r.total_elapsed_time DESC`

func (m *msCollector) collectSessions(ctx context.Context, r *Report) error {
	rows, err := m.db.QueryContext(ctx, msSessionsSQL)
	if err != nil {
		return fmt.Errorf("dm_exec_sessions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			s          Session
			host, prog string
			sessStatus string
			openTxn    int
			reqStatus  string
			command    string
			waitType   string
			blockedBy  int
			waitMS     int64
			elapsedMS  int64
			xactSecs   int64
		)
		if err := rows.Scan(&s.PID, &s.User, &host, &s.DB, &prog, &sessStatus,
			&openTxn, &reqStatus, &command, &waitType, &blockedBy, &waitMS,
			&elapsedMS, &xactSecs, &s.Query); err != nil {
			return fmt.Errorf("scan session: %w", err)
		}
		s.Client = host
		s.App = prog
		s.Wait = waitType
		s.Query = truncQuery(s.Query, 120)

		active := command != "" // a row in dm_exec_requests means a running request
		switch {
		case openTxn > 0 && !active:
			s.State = "idle in transaction"
		case active:
			s.State = "active"
		default:
			s.State = "idle"
		}
		if xactSecs > 0 {
			s.XactAge = time.Duration(xactSecs) * time.Second
		}
		if active {
			s.QueryAge = time.Duration(elapsedMS) * time.Millisecond
		}
		if blockedBy > 0 {
			s.BlockedBy = []int{blockedBy}
			s.LockWait = time.Duration(waitMS) * time.Millisecond
		}
		r.Sessions = append(r.Sessions, s)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return nil
}

// collectBlocking turns each session's blocking_session_id into a chain edge,
// enriching it with the blocker's and blocked session's current query text.
func (m *msCollector) collectBlocking(r *Report) {
	byPID := map[int]Session{}
	for _, s := range r.Sessions {
		byPID[s.PID] = s
	}
	for _, s := range r.Sessions {
		for _, blocker := range s.BlockedBy {
			r.Blocking = append(r.Blocking, BlockingChain{
				BlockerPID: blocker,
				BlockedPID: s.PID,
				Blocker:    byPID[blocker].Query,
				Blocked:    s.Query,
			})
		}
	}
}

// collectPrepared lists distributed transactions stuck awaiting resolution
// (transaction_state 5 = prepared / in-doubt) — SQL Server's orphaned-2PC case.
func (m *msCollector) collectPrepared(ctx context.Context, r *Report) {
	rows, err := m.db.QueryContext(ctx, `
SELECT CONVERT(varchar(40), transaction_id),
       DATEDIFF(SECOND, transaction_begin_time, GETDATE())
FROM sys.dm_tran_active_transactions
WHERE transaction_state = 5`)
	if err != nil {
		r.NotChecked = append(r.NotChecked, refused("in-doubt distributed transactions", err, ""))
		return
	}
	defer rows.Close()
	for rows.Next() {
		var x PreparedXact
		var age int64
		if err := rows.Scan(&x.GID, &age); err != nil {
			r.NotChecked = append(r.NotChecked, refused("in-doubt distributed transactions", err, ""))
			return
		}
		x.Age = time.Duration(age) * time.Second
		r.Prepared = append(r.Prepared, x)
	}
	if err := rows.Err(); err != nil {
		r.NotChecked = append(r.NotChecked, refused("in-doubt distributed transactions", err, ""))
	}
}

// collectReplication reports Always On secondary-replica redo lag, if any AG is
// configured. Absent AG the DMV is empty; absent the feature it errors — either
// way we degrade to no replication detail.
func (m *msCollector) collectReplication(ctx context.Context, r *Report) {
	rows, err := m.db.QueryContext(ctx, `
SELECT COALESCE(ar.replica_server_name, ''),
       COALESCE(drs.synchronization_state_desc, ''),
       COALESCE(drs.log_send_queue_size, 0) * 1024,
       CASE WHEN drs.log_send_queue_size IS NULL THEN 0 ELSE 1 END,
       COALESCE(DATEDIFF(SECOND, drs.last_commit_time, GETDATE()), 0)
FROM sys.dm_hadr_database_replica_states drs
JOIN sys.availability_replicas ar ON ar.replica_id = drs.replica_id
WHERE drs.is_local = 0`)
	if err != nil {
		r.NotChecked = append(r.NotChecked, refused("Always On replicas", err, ""))
		return
	}
	defer rows.Close()
	for rows.Next() {
		var rep ReplicaState
		var lagSecs int64
		if err := rows.Scan(&rep.App, &rep.State, &rep.LagBytes, &rep.LagBytesKnown, &lagSecs); err != nil {
			r.NotChecked = append(r.NotChecked, refused("Always On replicas", err, ""))
			return
		}
		rep.LagTime = time.Duration(lagSecs) * time.Second
		r.Replicas = append(r.Replicas, rep)
	}
	if err := rows.Err(); err != nil {
		r.NotChecked = append(r.NotChecked, refused("Always On replicas", err, ""))
	}
}

func (m *msCollector) flagSessions(r *Report) {
	for i := range r.Sessions {
		s := &r.Sessions[i]
		blocked := len(s.BlockedBy) > 0
		if r.stuck(s) {
			s.Flags = append(s.Flags, "blocked")
		}
		if s.State == "idle in transaction" && s.XactAge >= m.opts.IdleTxnThreshold {
			s.Flags = append(s.Flags, "idle-in-txn")
		}
		// Don't double-count a lock-waiter: its elapsed time is wait, not work.
		if !blocked && s.State == "active" && s.QueryAge >= m.opts.LongQueryThreshold {
			s.Flags = append(s.Flags, "long-query")
		}
	}
}

func (m *msCollector) flag(r *Report) {
	var idle, long int
	for _, s := range r.Sessions {
		for _, f := range s.Flags {
			switch f {
			case "idle-in-txn":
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
		if x.Age >= m.opts.PreparedThreshold {
			orphans++
		}
	}
	if orphans > 0 {
		r.Flags = append(r.Flags, words.Count(orphans, "in-doubt distributed xact"))
	}
	for _, rep := range r.Replicas {
		if rep.LagTime >= m.opts.ReplLagThreshold {
			r.flag(fmt.Sprintf("replica %s lagging %s", repName(rep), rep.LagTime.Round(time.Second)),
				"see which queue grows: SELECT log_send_queue_size, redo_queue_size FROM sys.dm_hadr_database_replica_states;")
		}
	}
}
