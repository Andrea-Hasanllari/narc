package db

import (
	"net"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// ServerAddr pulls the server address out of any of the three DSN grammars narc
// accepts, so `why`'s target-mismatch guard and `db`'s connect errors work whichever was used. The
// password is never touched, only skipped past.
//
// port is 0 when the DSN relies on the engine default; callers treat that as
// "unknown", not as a mismatch. host is a path for a PostgreSQL Unix socket. ok
// is false when the DSN doesn't say, or names several servers.
func ServerAddr(dsn string) (host string, port int, ok bool) {
	if host, port, ok, sure := postgresAddr(dsn); sure {
		return host, port, ok
	}
	split := func(hostport string) (string, int, bool) {
		hostport = strings.TrimSpace(hostport)
		if hostport == "" {
			return "", 0, false
		}
		if h, p, err := net.SplitHostPort(hostport); err == nil {
			n, _ := strconv.Atoi(p)
			return h, n, true
		}
		// MSSQL's "server=host,1433" spelling.
		if h, p, found := strings.Cut(hostport, ","); found {
			if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
				return strings.TrimSpace(h), n, true
			}
		}
		return strings.Trim(hostport, "[]"), 0, true
	}

	if _, rest, found := strings.Cut(dsn, "://"); found {
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			rest = rest[at+1:] // skip userinfo, password included
		}
		hostport, _, _ := strings.Cut(rest, "/")
		hostport, _, _ = strings.Cut(hostport, "?")
		return split(hostport)
	}
	// MySQL native: user:pass@tcp(host:port)/db
	if _, rest, found := strings.Cut(dsn, "@tcp("); found {
		if hostport, _, closed := strings.Cut(rest, ")"); closed {
			return split(hostport)
		}
	}
	// ADO / libpq key=value
	var kvHost string
	var kvPort int
	for _, field := range strings.FieldsFunc(dsn, func(r rune) bool { return r == ';' || r == ' ' }) {
		k, v, found := strings.Cut(field, "=")
		if !found {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "server", "host", "data source", "addr":
			h, p, gotIt := split(v)
			if gotIt {
				kvHost = h
				if p != 0 {
					kvPort = p
				}
			}
		case "port":
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				kvPort = n
			}
		}
	}
	if kvHost != "" {
		return kvHost, kvPort, true
	}
	return "", 0, false
}

// postgresAddr asks the driver, because a PostgreSQL DSN has more than one
// place for the host: "postgres:///app?host=db2" and "postgres://db1/app?host=db2"
// both go to db2, and reading the part before the slash gave db1, or nothing
// (F112). sure is false for a DSN that isn't PostgreSQL's.
func postgresAddr(dsn string) (host string, port int, ok, sure bool) {
	scheme, _, isURL := strings.Cut(dsn, "://")
	switch {
	case isURL && scheme != "postgres" && scheme != "postgresql":
		return "", 0, false, false
	case !isURL && !strings.Contains(dsn, "host=") && !strings.Contains(dsn, "dbname="):
		return "", 0, false, false
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return "", 0, false, false
	}
	for _, f := range cfg.Fallbacks { // also the same server without TLS
		if f.Host != cfg.Host || f.Port != cfg.Port {
			return "", 0, false, true
		}
	}
	return cfg.Host, int(cfg.Port), cfg.Host != "", true
}

// EngineFromDSN reads the engine off a connection string's scheme or grammar,
// so $NARC_DSN is enough and needs no second variable. "" when it can't tell;
// ParseEngine takes the result.
func EngineFromDSN(dsn string) string {
	if scheme, _, ok := strings.Cut(dsn, "://"); ok {
		return scheme
	}
	if strings.Contains(dsn, "@tcp(") {
		return "mysql" // go-sql-driver's native form
	}
	if strings.Contains(strings.ToLower(dsn), "server=") {
		return "mssql" // ADO key=value
	}
	return ""
}
