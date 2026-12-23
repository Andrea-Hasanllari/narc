package db

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Redaction has to work across all three connection-string grammars narc
// accepts, because a password leaking into a log or a pasted ticket is the whole
// point of finding ⑫.
func TestRedact(t *testing.T) {
	tests := []struct {
		name   string
		conn   string
		secret string // must not survive
		keep   string // must survive, so the output stays useful for diagnosis
	}{
		{
			name:   "postgres URL",
			conn:   "postgres://narc:s3cr3t@db.internal:5432/app?sslmode=require",
			secret: "s3cr3t",
			keep:   "db.internal:5432",
		},
		{
			name:   "mysql URL",
			conn:   "mysql://root:hunter2@10.0.0.5:3306/app",
			secret: "hunter2",
			keep:   "10.0.0.5:3306",
		},
		{
			name:   "go-sql-driver native DSN",
			conn:   "root:tiger@tcp(127.0.0.1:3307)/app?parseTime=true",
			secret: "tiger",
			keep:   "tcp(127.0.0.1:3307)",
		},
		{
			name:   "mssql ADO string",
			conn:   "server=sql01,1433;user id=sa;password=Narc_Passw0rd!;database=master",
			secret: "Narc_Passw0rd!",
			keep:   "sql01,1433",
		},
		{
			name:   "mssql ADO with pwd alias",
			conn:   "server=sql01;user id=sa;pwd=Sh0rtcut;database=master",
			secret: "Sh0rtcut",
			keep:   "sql01",
		},
		{
			name:   "sqlserver URL",
			conn:   "sqlserver://sa:C0mpl3x%21@sql01:1433?database=master",
			secret: "C0mpl3x%21",
			keep:   "sql01:1433",
		},
		{
			name:   "libpq key=value",
			conn:   "host=db.internal port=5432 user=narc password=leaky dbname=app",
			secret: "leaky",
			keep:   "db.internal",
		},
		{
			name:   "password containing an @",
			conn:   "postgres://narc:p%40ss@word@db:5432/app",
			secret: "word",
			keep:   "db:5432",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.conn)
			if strings.Contains(got, tc.secret) {
				t.Errorf("Redact(%q) = %q — still contains the secret %q", tc.conn, got, tc.secret)
			}
			if !strings.Contains(got, tc.keep) {
				t.Errorf("Redact(%q) = %q — lost %q, which diagnosis needs", tc.conn, got, tc.keep)
			}
		})
	}
}

// A driver error quotes the connection string back verbatim. Wrapping it isn't
// enough — the message text itself has to be rewritten.
func TestScrubRewritesDriverErrorText(t *testing.T) {
	conn := "postgres://narc:s3cr3t@db:5432/app"
	raw := errors.New(`failed to connect to "postgres://narc:s3cr3t@db:5432/app": timeout`)

	got := scrub(conn, raw)
	if strings.Contains(got.Error(), "s3cr3t") {
		t.Errorf("scrub leaked the password: %v", got)
	}
	if !strings.Contains(got.Error(), "timeout") {
		t.Errorf("scrub lost the actual cause: %v", got)
	}
}

// A password with a character that means something in a URL breaks the parsing,
// and a parser quotes what it could not read (F102).
func TestOpenNeverPrintsAPasswordItCannotParse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // nothing is dialled
	for engine, scheme := range map[Engine]string{Postgres: "postgres", MySQL: "mysql", MSSQL: "sqlserver"} {
		for _, pass := range []string{"zq%ssx", "zq/ssx", "zq#ssx", "zq?ssx", "zq[ssx", "zq@ssx", "12/ssx", "12?ssx", "12#ssx"} {
			_, err := Open(ctx, engine, scheme+"://root:"+pass+"@127.0.0.1:1/db", Options{})
			if err == nil {
				t.Fatalf("%s %s: opened without a server", engine, pass)
			}
			for _, piece := range []string{"zq", "ssx", ":12"} {
				if strings.Contains(err.Error(), piece) {
					t.Errorf("%s %s: the error holds %q: %v", engine, pass, piece, err)
				}
			}
		}
	}
}

func TestMySQLURLKeepsAnIPv6Host(t *testing.T) {
	_, addr, err := mysqlDSN("mysql://root:x@[::1]:3307/db")
	if err != nil || addr != "[::1]:3307" {
		t.Errorf("addr = %q, %v, want [::1]:3307", addr, err)
	}
}

func TestScrubPassesThroughWhenNothingToHide(t *testing.T) {
	if scrub("", nil) != nil {
		t.Error("scrub(nil) should be nil")
	}
	// No secret in the text: the original error must be returned unchanged, so
	// errors.Is still works for callers in that case.
	orig := errors.New("connection refused")
	if got := scrub("postgres://narc:pw@db/app", orig); !errors.Is(got, orig) {
		t.Errorf("scrub replaced an error with nothing to redact: %v", got)
	}
}

func TestMillis(t *testing.T) {
	if got := millis(stmtTimeout); got != "5000" {
		t.Errorf("millis(stmtTimeout) = %s, want 5000", got)
	}
	if got := millis(lockTimeout); got != "2000" {
		t.Errorf("millis(lockTimeout) = %s, want 2000", got)
	}
}

func TestEngineFromDSN(t *testing.T) {
	tests := []struct{ dsn, want string }{
		{"postgres://u:p@h:5432/d", "postgres"},
		{"mysql://u:p@h:3306/d", "mysql"},
		{"sqlserver://sa:p@h:1433", "sqlserver"},
		{"u:p@tcp(127.0.0.1:3306)/d", "mysql"},
		{"server=sql01;user id=sa;password=x", "mssql"},
		{"nonsense", ""},
	}
	for _, tc := range tests {
		if got := EngineFromDSN(tc.dsn); got != tc.want {
			t.Errorf("EngineFromDSN(%q) = %q, want %q", tc.dsn, got, tc.want)
		}
	}
}
