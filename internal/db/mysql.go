package db

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// myCollector reads MySQL/MariaDB's information_schema, performance_schema and
// sys views over a single connection. Read-only.
type myCollector struct {
	db   *sql.DB
	opts Options
	addr string
}

func openMySQL(ctx context.Context, conn string, opts Options) (Collector, error) {
	dsn, addr, err := mysqlDSN(conn)
	if err != nil {
		return nil, err
	}
	d, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, scrub(conn, fmt.Errorf("mysql open: %w", err))
	}
	// One connection is all we need; keep the pool honest. It also means the
	// session settings below apply to every query narc runs.
	d.SetMaxOpenConns(1)
	if err := d.PingContext(ctx); err != nil {
		d.Close()
		return nil, scrub(conn, fmt.Errorf("connect: %w", err))
	}
	hardenMySQL(ctx, d)
	return &myCollector{db: d, opts: opts, addr: addr}, nil
}

// hardenMySQL bounds narc's footprint on a server that's already struggling.
// Best-effort by design: MariaDB and older MySQL don't support every knob, and
// failing to harden is not a reason to refuse to diagnose.
func hardenMySQL(ctx context.Context, d *sql.DB) {
	for _, stmt := range []string{
		// MySQL's statement timeout, in milliseconds. SELECT-only — which is all
		// narc issues. (MariaDB spells this max_statement_time, in seconds.)
		"SET SESSION max_execution_time = " + millis(stmtTimeout),
		"SET SESSION max_statement_time = " + strconv.Itoa(int(stmtTimeout.Seconds())),
		// innodb_lock_wait_timeout is in seconds, minimum 1.
		"SET SESSION innodb_lock_wait_timeout = " + strconv.Itoa(max(1, int(lockTimeout.Seconds()))),
		"SET SESSION TRANSACTION READ ONLY",
	} {
		_, _ = d.ExecContext(ctx, stmt)
	}
}

// mysqlDSN accepts either a go-sql-driver native DSN
// (user:pass@tcp(host:port)/db) or a mysql:// URL and returns a native DSN plus
// the host:port we're connecting to for display.
func mysqlDSN(conn string) (dsn, addr string, err error) {
	if strings.Contains(conn, "://") {
		u, err := url.Parse(conn)
		if err != nil {
			return "", "", errBadURL
		}
		host := u.Hostname()
		port := u.Port()
		if port == "" {
			port = "3306"
		}
		addr = net.JoinHostPort(host, port)
		cred := u.User.Username()
		if pass, ok := u.User.Password(); ok {
			cred += ":" + pass
		}
		dbname := strings.TrimPrefix(u.Path, "/")
		dsn = fmt.Sprintf("%s@tcp(%s)/%s", cred, addr, dbname)
		if u.RawQuery != "" {
			dsn += "?" + u.RawQuery
		}
		return dsn, addr, nil
	}
	cfg, err := mysql.ParseDSN(conn)
	if err != nil {
		return "", "", scrub(conn, fmt.Errorf("mysql dsn: %w", err))
	}
	return conn, cfg.Addr, nil
}

func (m *myCollector) Close() error { return m.db.Close() }

func (m *myCollector) Collect(ctx context.Context) (*Report, error) {
	r := &Report{Engine: MySQL, Server: m.addr, CollectedAt: time.Now()}

	if err := m.collectMeta(ctx, r); err != nil {
		return nil, err
	}
	if err := m.collectSessions(ctx, r); err != nil {
		return nil, err
	}
	if err := m.collectBlocking(ctx, r); err != nil {
		return nil, err
	}
	m.collectPrepared(ctx, r)    // best-effort (needs XA_RECOVER_ADMIN)
	m.collectReplication(ctx, r) // best-effort (only if this server is a replica)

	// wait_age_secs is a difference of whole seconds, so a wait of 10ms across a
	// second's edge reads as 1. One second more is a wait that really lasted.
	r.settleWaits(m.opts.LockWaitThreshold + time.Second)
	m.flagSessions(r)
	m.flag(r)
	return r, nil
}

func (m *myCollector) collectMeta(ctx context.Context, r *Report) error {
	var version string
	if err := m.db.QueryRowContext(ctx, `SELECT VERSION()`).Scan(&version); err != nil {
		return fmt.Errorf("server version: %w", err)
	}
	r.Version = "MySQL " + version

	var name string
	var uptime int64
	if err := m.db.QueryRowContext(ctx,
		`SHOW GLOBAL STATUS LIKE 'Uptime'`).Scan(&name, &uptime); err == nil {
		r.Uptime = time.Duration(uptime) * time.Second
	}
	return nil
}

// mySessionsSQL joins the thread list with InnoDB's transaction view so we can
// tell an idle connection apart from one sitting on an open transaction, and
// know how long that transaction has been alive.
const mySessionsSQL = `
SELECT p.ID,
       COALESCE(p.USER, ''),
       COALESCE(p.HOST, ''),
       COALESCE(p.DB, ''),
       COALESCE(p.COMMAND, ''),
       COALESCE(p.TIME, 0),
       COALESCE(p.STATE, ''),
       COALESCE(p.INFO, ''),
       COALESCE(t.trx_state, ''),
       COALESCE(TIMESTAMPDIFF(SECOND, t.trx_started, NOW()), 0)
FROM information_schema.PROCESSLIST p
LEFT JOIN information_schema.INNODB_TRX t ON t.trx_mysql_thread_id = p.ID
WHERE p.ID <> CONNECTION_ID()
  AND COALESCE(p.COMMAND, '') NOT IN ('Daemon', 'Binlog Dump', 'Binlog Dump GTID')
ORDER BY p.TIME DESC`

func (m *myCollector) collectSessions(ctx context.Context, r *Report) error {
	rows, err := m.db.QueryContext(ctx, mySessionsSQL)
	if err != nil {
		return fmt.Errorf("processlist: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			s          Session
			host, cmd  string
			timeSecs   int64
			threadStat string
			trxState   string
			xactSecs   int64
		)
		if err := rows.Scan(&s.PID, &s.User, &host, &s.DB, &cmd, &timeSecs,
			&threadStat, &s.Query, &trxState, &xactSecs); err != nil {
			return fmt.Errorf("scan session: %w", err)
		}
		s.Client = host
		s.Wait = threadStat
		s.Query = truncQuery(s.Query, 120)

		inTxn := trxState != ""
		switch {
		case inTxn && cmd == "Sleep":
			s.State = "idle in transaction"
		case cmd == "Sleep":
			s.State = "idle"
		case cmd == "Query":
			s.State = "active"
		default:
			s.State = strings.ToLower(cmd)
		}
		if inTxn {
			s.XactAge = time.Duration(xactSecs) * time.Second
		}
		if cmd == "Query" {
			s.QueryAge = time.Duration(timeSecs) * time.Second
		}
		s.ifReplicationThread()
		r.Sessions = append(r.Sessions, s)
	}
	return rows.Err()
}

// ifReplicationThread sets the server's own replication threads apart. They wait for
// work as a "Query" for as long as they run, which read as a long query on every
// healthy replica. They stay in the list: one can be stuck behind a lock.
func (s *Session) ifReplicationThread() {
	if s.User == "system user" && s.Client == "" {
		s.State, s.QueryAge = "replication", 0
	}
}

// collectBlocking reads sys.innodb_lock_waits, which already resolves lock
// graph edges to processlist thread ids and the queries on each side.
func (m *myCollector) collectBlocking(ctx context.Context, r *Report) error {
	rows, err := m.db.QueryContext(ctx, `
SELECT blocking_pid, waiting_pid, COALESCE(wait_age_secs, 0),
       COALESCE(blocking_query, ''), COALESCE(waiting_query, '')
FROM sys.innodb_lock_waits`)
	if err != nil {
		// The view needs all of these, PROCESS too, and without PROCESS the
		// process list above holds this user's own threads only.
		r.NotChecked = append(r.NotChecked, Gap{
			What: "lock waits, and perhaps other users' sessions",
			Why:  err.Error(),
			Fix: fmt.Sprintf("GRANT PROCESS ON *.* TO %[1]s; GRANT SELECT, EXECUTE ON sys.* TO %[1]s; "+
				"GRANT SELECT ON performance_schema.* TO %[1]s;", m.account(ctx)),
			Blind: true,
		})
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var b BlockingChain
		var waited int64
		if err := rows.Scan(&b.BlockerPID, &b.BlockedPID, &waited, &b.Blocker, &b.Blocked); err != nil {
			return fmt.Errorf("scan lock wait: %w", err)
		}
		b.Blocker = truncQuery(b.Blocker, 120)
		b.Blocked = truncQuery(b.Blocked, 120)
		r.Blocking = append(r.Blocking, b)
		for i := range r.Sessions {
			if s := &r.Sessions[i]; s.PID == b.BlockedPID {
				s.BlockedBy = append(s.BlockedBy, b.BlockerPID)
				s.LockWait = max(s.LockWait, time.Duration(waited)*time.Second)
			}
		}
	}
	return rows.Err()
}

// collectPrepared lists open XA transactions left in PREPARED state — MySQL's
// equivalent of an orphaned 2PC. XA RECOVER carries no age, so Age stays zero.
func (m *myCollector) collectPrepared(ctx context.Context, r *Report) {
	rows, err := m.db.QueryContext(ctx, `XA RECOVER`)
	if err != nil {
		r.NotChecked = append(r.NotChecked, refused("prepared XA transactions", err,
			"GRANT XA_RECOVER_ADMIN ON *.* TO "+m.account(ctx)+";"))
		return
	}
	defer rows.Close()
	for rows.Next() {
		var formatID, gtridLen, bqualLen int64
		var data string
		if err := rows.Scan(&formatID, &gtridLen, &bqualLen, &data); err != nil {
			r.NotChecked = append(r.NotChecked, refused("prepared XA transactions", err, ""))
			return
		}
		r.Prepared = append(r.Prepared, PreparedXact{GID: data})
	}
	if err := rows.Err(); err != nil {
		r.NotChecked = append(r.NotChecked, refused("prepared XA transactions", err, ""))
	}
}

// collectReplication reports lag if the connected server is itself a replica.
// Unlike Postgres (primary's view), MySQL exposes replay lag on the replica via
// SHOW REPLICA STATUS (8.0.22+) / SHOW SLAVE STATUS.
func (m *myCollector) collectReplication(ctx context.Context, r *Report) {
	channels, err := m.replicaStatus(ctx)
	if err != nil {
		r.NotChecked = append(r.NotChecked, refused("replication", err,
			"GRANT "+replicationGrant(err)+" ON *.* TO "+m.account(ctx)+";"))
		return
	}
	for _, row := range channels {
		r.addMySQLReplica(row)
	}
}

// replicationGrant is the privilege to ask for. MariaDB split it off in 10.5, and
// the refusal itself is what names the one this server wants.
func replicationGrant(refusal error) string {
	if strings.Contains(refusal.Error(), "SLAVE MONITOR") {
		return "SLAVE MONITOR"
	}
	return "REPLICATION CLIENT"
}

func (r *Report) addMySQLReplica(row map[string]string) {
	rep := ReplicaState{
		App:   "source " + firstNonEmpty(row["Source_Host"], row["Master_Host"]),
		State: replIOSQL(row),
	}
	forChannel := ""
	if ch := row["Channel_Name"]; ch != "" {
		rep.App += " (channel " + ch + ")"
		forChannel = " FOR CHANNEL '" + strings.ReplaceAll(ch, "'", "''") + "'"
	}
	if name := row["Connection_name"]; name != "" { // MariaDB
		rep.App += " (connection " + name + ")"
		forChannel = " '" + strings.ReplaceAll(name, "'", "''") + "'"
	}
	if v := firstNonEmpty(row["Seconds_Behind_Source"], row["Seconds_Behind_Master"]); v != "" {
		if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
			rep.LagTime = time.Duration(secs) * time.Second
		}
	}
	r.Replicas = append(r.Replicas, rep)
	if rep.State != "streaming" {
		start := "START REPLICA"
		if _, older := row["Slave_IO_Running"]; older {
			start = "START SLAVE"
		}
		r.flag(stoppedReplication(rep, row), "unless someone stopped it on purpose, fix the error it names, then on this server: "+start+forChannel+";")
	}
}

// stoppedReplication says that this replica gets or applies nothing new. The
// server gives no lag for one that stands still, and that read as no lag at all.
func stoppedReplication(rep ReplicaState, row map[string]string) string {
	s := fmt.Sprintf("replication from %s is not running (%s)", rep.App, rep.State)
	why := firstNonEmpty(row["Last_SQL_Error"], row["Last_IO_Error"])
	if why != "" {
		s += ": " + truncQuery(why, 400)
	}
	return s
}

// replicaStatus runs SHOW REPLICA STATUS (falling back to the legacy spelling)
// and returns one column→value map per replication channel. Only the first was
// read once, so a channel that had stopped behind a healthy one was not seen
// (F113). The error is the first spelling's, when neither was accepted.
func (m *myCollector) replicaStatus(ctx context.Context) ([]map[string]string, error) {
	// MariaDB shows only the default connection unless it is asked for all, so a
	// named one that had stopped was no replication at all (F141). MySQL lists
	// every channel by itself, and does not know this spelling.
	if rows, err := m.db.QueryContext(ctx, "SHOW ALL SLAVES STATUS"); err == nil {
		defer rows.Close()
		return scanRowMaps(rows)
	}
	var refusal error
	for _, q := range []string{"SHOW REPLICA STATUS", "SHOW SLAVE STATUS"} {
		rows, err := m.db.QueryContext(ctx, q)
		if err != nil {
			if refusal == nil {
				refusal = err
			}
			continue
		}
		channels, err := scanRowMaps(rows)
		rows.Close()
		return channels, err
	}
	return nil, refusal
}

// account is the user the server matched this login to, quoted for a GRANT.
func (m *myCollector) account(ctx context.Context) string {
	var current string
	if err := m.db.QueryRowContext(ctx, `SELECT CURRENT_USER()`).Scan(&current); err != nil {
		return "<user>"
	}
	return myAccount(current)
}

func (m *myCollector) flagSessions(r *Report) {
	for i := range r.Sessions {
		s := &r.Sessions[i]
		if r.stuck(s) {
			s.Flags = append(s.Flags, "blocked")
		}
		if s.State == "idle in transaction" && s.XactAge >= m.opts.IdleTxnThreshold {
			s.Flags = append(s.Flags, "idle-in-txn")
		}
		// Don't double-count a lock-waiter: its time is spent waiting, not running.
		if len(s.BlockedBy) == 0 && s.State == "active" && s.QueryAge >= m.opts.LongQueryThreshold {
			s.Flags = append(s.Flags, "long-query")
		}
	}
}

func (m *myCollector) flag(r *Report) {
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
	if len(r.Prepared) > 0 {
		r.Flags = append(r.Flags, words.Count(len(r.Prepared), "prepared XA xact"))
	}
	for _, rep := range r.Replicas {
		if rep.LagTime >= m.opts.ReplLagThreshold {
			r.flag(fmt.Sprintf("replica behind %s lagging %s", repName(rep), rep.LagTime.Round(time.Second)),
				"see what its applier is doing: narc db mysql --all")
		}
	}
}

func replIOSQL(row map[string]string) string {
	io := firstNonEmpty(row["Replica_IO_Running"], row["Slave_IO_Running"])
	sql := firstNonEmpty(row["Replica_SQL_Running"], row["Slave_SQL_Running"])
	if io == "Yes" && sql == "Yes" {
		return "streaming"
	}
	return fmt.Sprintf("IO=%s SQL=%s", dashIf(io), dashIf(sql))
}

func dashIf(s string) string {
	if s == "" {
		return "?"
	}
	return s
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// scanRowMaps reads a result set into one column→value map per row, with every
// value as text. Used for the wide, version-dependent SHOW REPLICA STATUS output
// where the column set isn't known ahead of time.
func scanRowMaps(rows *sql.Rows) ([]map[string]string, error) {
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []map[string]string
	for rows.Next() {
		cells := make([]sql.RawBytes, len(cols))
		dest := make([]any, len(cols))
		for i := range cells {
			dest[i] = &cells[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		row := make(map[string]string, len(cols))
		for i, c := range cols {
			row[c] = string(cells[i])
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
