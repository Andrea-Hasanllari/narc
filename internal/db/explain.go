package db

import (
	"errors"
	"net"
	"strconv"
	"strings"
)

// ConnectFailure is a failure to reach or log in to a database, said the way
// narc says everything else: what it means, and what to do.
//
// `narc db` used to print the driver's error as it came — for a refused port,
// four "dial error" lines (pgx tries both address families, with and without
// TLS) — from the one command a person runs when the database is already the
// suspect. Which layer refused is the first thing they need to know.
type ConnectFailure struct {
	What   string // one line, no trailing period
	Fix    string
	Detail string // the driver's own words, first line only, credentials scrubbed

	// LoginRefused: the server judged this user and password and said no.
	// Asking again gives the same answer and may lock the account.
	LoginRefused bool
}

// ExplainConnect classifies err from Open. ok is false when the error is not
// one narc recognises; the caller prints it as it is.
func ExplainConnect(err error, conn string) (ConnectFailure, bool) {
	if err == nil {
		return ConnectFailure{}, false
	}
	err = scrub(conn, err)
	var masked *scrubbedError
	if errors.As(err, &masked) {
		return masked.failure, masked.understood
	}
	return explain(err.Error(), err.Error(), conn)
}

// explain classifies a driver's message. raw is what the driver said and is
// only matched against; shown is the same text, line for line, with the secrets
// masked, and is the only one that may appear in the result.
func explain(raw, shown, conn string) (ConnectFailure, bool) {
	low := strings.ToLower(raw)

	target := "the server"
	why := "narc why <host:port>"
	if h, p, ok := ServerAddr(conn); ok && h != "" {
		target = h
		why = "narc why " + h
		if p != 0 {
			target = net.JoinHostPort(h, strconv.Itoa(p))
			why = "narc why " + target
		}
	}

	// evidence is the driver's line that decided the verdict. pgx tries
	// every address, with and without TLS, one line each; the first line is
	// often a TLS refusal that has nothing to do with the real failure.
	// The last key that matched belongs to the case that won: a case that
	// fails part-way (has("database") && has("does not exist")) is followed
	// by the winning case's own has() call, which overwrites it.
	lastHit := ""
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(low, s) {
				lastHit = s
				return true
			}
		}
		return false
	}

	var f ConnectFailure
	switch {
	// The server answered: these are the database talking, so check them
	// before the network-level failures a multi-address dial also reports.
	case has("password authentication failed", "28p01", "access denied for user", "error 1045",
		"login failed for user", "error 18456"):
		f = ConnectFailure{
			What: "the server at " + target + " is up and answering, and refused the credentials",
			Fix:  "check the user and password in the connection string; the server's log says which was wrong",

			LoginRefused: true,
		}
	case has("role ") && has("does not exist"):
		f = ConnectFailure{
			What: "the server at " + target + " is up; the user in the connection string does not exist there",
			Fix:  "check the user name in the connection string",

			LoginRefused: true,
		}
	case has("no pg_hba.conf entry", "28000"):
		f = ConnectFailure{
			What: "the server at " + target + " is up, and does not accept this user from this host",
			Fix:  "add a pg_hba.conf line for this client, or connect from a host it already allows",
		}
	case has("3d000", "unknown database", "error 1049", "cannot open database") ||
		(has("database") && has("does not exist")):
		f = ConnectFailure{
			What: "the server at " + target + " is up; the database named in the connection string does not exist",
			Fix:  "check the database name in the connection string",
		}
	case has("too many connections", "too many clients", "53300", "remaining connection slots are reserved", "error 1040"):
		f = ConnectFailure{
			What: "the server at " + target + " is out of connection slots — narc can't get in either, which may be the incident",
			Fix:  "connect as a superuser (it keeps reserved slots), and find who holds them: narc conns on the client hosts",
		}
	case has("connection refused"):
		f = ConnectFailure{
			What: "nothing is listening at " + target,
			Fix:  "start the database, or check the host and port in the connection string: " + why,
		}
	case has("no route to host", "network is unreachable", "host is unreachable"):
		f = ConnectFailure{
			What: "this host has no route to " + target,
			Fix:  "check the address, then the route: " + why,
		}
	case has("no such host", "server misbehaving"):
		f = ConnectFailure{
			What: "the host name in the connection string does not resolve",
			Fix:  "check the name, then DNS: " + why,
		}
	case has("i/o timeout", "deadline exceeded", "timed out", "timeout expired"):
		f = ConnectFailure{
			What: target + " did not answer in time — a firewall dropping the packets, or a host that is down",
			Fix:  "walk the layers to it: " + why,
		}
	case has("server refused tls", "tls: ", "ssl is not enabled", "does not support ssl"):
		f = ConnectFailure{
			What: "the server at " + target + " and the connection string disagree about TLS",
			Fix:  "match them: sslmode=disable (Postgres), tls=false (MySQL) or encrypt=disable (SQL Server) if the server has no TLS; otherwise enable it there",
		}
	default:
		return ConnectFailure{}, false
	}
	f.Detail = lineWith(raw, shown, lastHit)
	return f, true
}

// lineWith returns the line of shown whose raw counterpart contains sub
// (case-insensitively), without the "connect: failed to connect to `user=…
// database=…`:" preamble the drivers put in front of everything.
func lineWith(raw, shown, sub string) string {
	lines := strings.Split(shown, "\n")
	for i, l := range strings.Split(raw, "\n") {
		if i < len(lines) && strings.Contains(strings.ToLower(l), sub) {
			l = strings.TrimSpace(lines[i])
			if i := strings.Index(l, "`: "); i >= 0 {
				l = l[i+3:]
			}
			return strings.TrimPrefix(l, "connect: ")
		}
	}
	return strings.TrimSpace(shown)
}
