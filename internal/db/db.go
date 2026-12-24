// Package db is narc's database-health one-shot: it connects to a running
// engine, reads its system/statistics views, and surfaces the things that
// actually cause production incidents — idle-in-transaction sessions, long
// queries, blocking chains, orphaned 2PC prepared transactions and replication
// lag — as one report with a red-flag summary. Read-only: narc inspects, it
// never kills a session or cancels a query.
package db

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Engine identifies a supported database backend.
type Engine string

const (
	Postgres Engine = "postgres"
	MySQL    Engine = "mysql"
	MSSQL    Engine = "mssql"
	Oracle   Engine = "oracle"
)

// ParseEngine normalizes the CLI engine token (pg, postgres, mariadb, ...) to a
// canonical Engine.
func ParseEngine(s string) (Engine, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pg", "postgres", "postgresql":
		return Postgres, nil
	case "mysql", "mariadb":
		return MySQL, nil
	case "mssql", "sqlserver", "sql-server":
		return MSSQL, nil
	case "oracle", "ora", "oracledb":
		// Refused here rather than after the connection-string warning: the
		// collector is a stub, and saying so first saves pasting a DSN for it.
		return "", fmt.Errorf("narc has no Oracle collector yet — it speaks pg, mysql and mssql")
	default:
		return "", fmt.Errorf("unknown engine %q (want pg|mysql|mssql)", s)
	}
}

// Session hardening applied to every connection narc opens.
//
// narc gets pointed at databases that are, by definition, already in trouble —
// that's why someone ran it. So it must not be able to make an incident worse.
// These bound its footprint structurally, at the server, rather than relying on
// the collectors' SQL staying read-only by discipline.
const (
	// AppName identifies narc in pg_stat_activity / dm_exec_sessions, so a DBA
	// who spots an extra connection mid-incident knows what it is.
	AppName = "narc"

	// stmtTimeout caps any single statement narc issues. Its queries are
	// catalog reads that normally return in milliseconds.
	stmtTimeout = 5 * time.Second

	// lockTimeout: narc takes no user locks, but a catalog read can still queue
	// behind DDL. Fail fast rather than joining the pile-up we came to diagnose.
	lockTimeout = 2 * time.Second
)

// Options tunes what counts as a red flag. Durations are wall-clock ages.
type Options struct {
	IdleTxnThreshold   time.Duration // idle-in-transaction older than this is flagged
	LongQueryThreshold time.Duration // a query running longer than this is flagged
	PreparedThreshold  time.Duration // a prepared (2PC) xact older than this is an orphan suspect
	ReplLagThreshold   time.Duration // replication replay lag worse than this is flagged
	// LockWaitThreshold: a lock wait shorter than this is a busy database, not
	// a blocked one.
	LockWaitThreshold time.Duration
}

// DefaultOptions returns field-sane thresholds.
func DefaultOptions() Options {
	return Options{
		IdleTxnThreshold:   60 * time.Second,
		LongQueryThreshold: 60 * time.Second,
		PreparedThreshold:  5 * time.Minute,
		ReplLagThreshold:   30 * time.Second,
		// PostgreSQL's own line: deadlock_timeout, 1s by default, is when it
		// starts to suspect a wait, and when log_lock_waits logs it.
		LockWaitThreshold: time.Second,
	}
}

// Session is one client backend's worth of state.
type Session struct {
	PID       int           `json:"pid"`
	User      string        `json:"user,omitempty"`
	DB        string        `json:"db,omitempty"`
	Client    string        `json:"client,omitempty"`
	App       string        `json:"app,omitempty"`
	State     string        `json:"state,omitempty"` // active | idle | idle in transaction | ...
	Wait      string        `json:"wait,omitempty"`  // wait_event_type:wait_event
	XactAge   time.Duration `json:"xact_age_ns"`     // time in the current transaction
	QueryAge  time.Duration `json:"query_age_ns"`    // time the current query has run
	Query     string        `json:"query,omitempty"`
	BlockedBy []int         `json:"blocked_by"`   // PIDs holding locks this session waits on
	LockWait  time.Duration `json:"lock_wait_ns"` // how long it has waited for that lock
	Flags     []string      `json:"flags"`        // per-session anomalies

	waitUnknown bool // blocked, and the server can't say for how long
}

// BlockingChain is a "who blocks whom" edge derived from the lock graph.
type BlockingChain struct {
	BlockerPID int    `json:"blocker_pid"`
	BlockedPID int    `json:"blocked_pid"`
	Blocker    string `json:"blocker,omitempty"` // blocker's current/last query (truncated)
	Blocked    string `json:"blocked,omitempty"` // blocked session's waiting query (truncated)
	// BlockerType is the blocker's backend_type: "client backend" normally, but
	// "autovacuum worker" / "parallel worker" / "logical replication worker" are
	// all real answers, and each changes what you should do about it. "gone"
	// means the blocker exited between the two queries, so the edge is stale.
	// Empty on engines that don't report it (⑱ is Postgres-only so far).
	BlockerType string `json:"blocker_type,omitempty"`
}

// ReplicaState is one downstream replica's standing from the primary's view.
type ReplicaState struct {
	Client   string `json:"client,omitempty"`
	App      string `json:"app,omitempty"`
	State    string `json:"state,omitempty"` // streaming | catchup | ...
	LagBytes int64  `json:"lag_bytes"`       // bytes of changes the replica is behind
	// LagBytesKnown is false where the server gives no such number: MySQL and
	// MariaDB. LagBytes is then 0, which read as "caught up" (F157).
	LagBytesKnown bool          `json:"lag_bytes_known"`
	LagTime       time.Duration `json:"lag_time_ns"` // replay lag in time; 0 is none, or not known
}

// PreparedXact is an open two-phase-commit transaction. Old ones are usually
// an orphan left by a crashed coordinator and silently hold locks/bloat.
type PreparedXact struct {
	GID   string        `json:"gid"`
	Owner string        `json:"owner,omitempty"`
	DB    string        `json:"db,omitempty"`
	Age   time.Duration `json:"age_ns"`
}

// Report is one db-health snapshot.
type Report struct {
	Engine      Engine          `json:"engine"`
	Server      string          `json:"server,omitempty"`  // host:port we connected to
	Version     string          `json:"version,omitempty"` // server version banner
	CollectedAt time.Time       `json:"collected_at"`
	Uptime      time.Duration   `json:"uptime_ns"`
	Sessions    []Session       `json:"sessions"`
	Blocking    []BlockingChain `json:"blocking"`
	// MomentaryWaits counts sessions caught waiting on a lock when none had
	// waited long enough to be a fault. Blocking is empty then.
	MomentaryWaits int            `json:"momentary_waits"`
	Prepared       []PreparedXact `json:"prepared"`
	Replicas       []ReplicaState `json:"replicas"`
	IdleSlots      []IdleSlot     `json:"idle_slots"` // replication slots nothing is connected to
	Flags          []string       `json:"flags"`      // report-level red-flag summary
	NotChecked     []Gap          `json:"not_checked"`

	remedies map[string]string // by flag, for those that are not about sessions
}

// Collector connects to one database and produces a Report. Implementations
// are read-only and must be Closed by the caller.
type Collector interface {
	Collect(ctx context.Context) (*Report, error)
	Close() error
}

// Open dials the given engine with a driver-native connection string and
// returns a ready Collector.
func Open(ctx context.Context, engine Engine, conn string, opts Options) (Collector, error) {
	c, err := open(ctx, engine, conn, opts)
	if err != nil {
		return nil, err
	}
	return plainCollector{c}, nil
}

func open(ctx context.Context, engine Engine, conn string, opts Options) (Collector, error) {
	if err := checkURL(conn); err != nil {
		return nil, err
	}
	switch engine {
	case Postgres:
		return openPostgres(ctx, conn, opts)
	case MySQL:
		return openMySQL(ctx, conn, opts)
	case MSSQL:
		return openMSSQL(ctx, conn, opts)
	default:
		return nil, fmt.Errorf("unsupported engine %q", engine)
	}
}

// truncQuery collapses whitespace and caps a SQL string for display, in
// characters: cutting at a byte offset split a multi-byte one in half.
func truncQuery(q string, max int) string {
	q = strings.Join(strings.Fields(q), " ")
	if r := []rune(q); max > 0 && len(r) > max {
		return string(r[:max-1]) + "…"
	}
	return q
}
