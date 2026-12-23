package db

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/plain"
)

// secretsIn returns every substring of conn that must never be echoed — the
// password, in whatever grammar the engine's connection string uses.
//
// Redaction works by substring replacement rather than by parsing and
// re-serialising, deliberately: a driver error routinely quotes the connection
// string back verbatim, and substring replacement can't leak through a form we
// failed to anticipate. Over-matching is safe here; under-matching is not.
func secretsIn(conn string) []string {
	var out []string
	add := func(s string) {
		if s != "" {
			out = append(out, s)
		}
	}
	isURL := strings.Contains(conn, "://")

	// scheme://user:pass@host/db  (postgres, mysql, sqlserver URL forms)
	if isURL {
		if u, err := url.Parse(conn); err == nil {
			if p, ok := u.User.Password(); ok {
				add(p) // percent-decoded form
			}
		}
		// url.Parse decodes the password, so the decoded value may not occur in
		// conn at all ("C0mpl3x%21" vs "C0mpl3x!"). Without the raw substring a
		// percent-encoded password survives redaction verbatim.
		add(rawURLPassword(conn))
	}

	// key=value pairs: MSSQL ADO (";" separated) and libpq (" " separated).
	for _, part := range strings.FieldsFunc(conn, func(r rune) bool {
		return r == ';' || r == ' '
	}) {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "password", "pwd":
			add(strings.TrimSpace(v))
		}
	}

	// go-sql-driver native DSN: user:pass@tcp(host:port)/db
	if !isURL {
		if at := strings.LastIndex(conn, "@"); at > 0 {
			if c := strings.Index(conn[:at], ":"); c >= 0 {
				add(conn[c+1 : at])
			}
		}
	}
	return out
}

// rawURLPassword returns the password exactly as it appears in a URL's userinfo,
// with no percent-decoding. Splitting on the *last* "@" in the authority is what
// lets a password containing "@" be found.
func rawURLPassword(conn string) string {
	i := strings.Index(conn, "://")
	if i < 0 {
		return ""
	}
	auth := conn[i+3:]
	if j := strings.IndexAny(auth, "/?#"); j >= 0 {
		auth = auth[:j]
	}
	at := strings.LastIndex(auth, "@")
	if at < 0 {
		return "" // no userinfo
	}
	_, pass, ok := strings.Cut(auth[:at], ":")
	if !ok {
		return "" // user with no password
	}
	return pass
}

// errBadURL quotes nothing. What does not parse can't be split into the part
// that is secret and the part that isn't, and the parser's own words hold pieces
// of the password too: with "a/b", it is `invalid port ":a"`.
var errBadURL = errors.New("the connection URL can't be read (it is not shown, because it may hold a password) — " +
	"in a user name or password, write % as %25, / as %2F, # as %23, ? as %3F, @ as %40 and [ as %5B")

// checkURL refuses a URL whose user name and password can't be told from the
// rest, before a driver sees it and quotes it (F102).
func checkURL(conn string) error {
	if !strings.Contains(conn, "://") {
		return nil
	}
	u, err := url.Parse(conn)
	if err != nil {
		return errBadURL
	}
	// "scheme://root:12/rest@host/db" parses: as host root, port 12.
	beforeParams, _, _ := strings.Cut(u.RawQuery, "=")
	if u.User == nil && strings.Contains(u.Path+u.Fragment+beforeParams, "@") {
		return errBadURL
	}
	return nil
}

// Redact returns conn with every secret masked — safe to print, log, or paste
// into a ticket.
func Redact(conn string) string {
	out := conn
	for _, s := range secretsIn(conn) {
		out = strings.ReplaceAll(out, s, "****")
	}
	return out
}

// scrub masks conn's secrets anywhere in err's text. Wrapping alone is not
// enough: the leak is inside the driver's own message, so the string itself has
// to be rewritten. That costs errors.Is/As against the driver error, which is
// the right trade — narc's callers only ever print these.
func scrub(conn string, err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	out := msg
	for _, s := range secretsIn(conn) {
		out = strings.ReplaceAll(out, s, "****")
	}
	// The server wrote part of this, and it is about to be printed.
	lines := strings.Split(out, "\n")
	for i := range lines {
		lines[i] = plain.Text(lines[i])
	}
	out = strings.Join(lines, "\n")
	if out == msg {
		return err
	}
	// Read the driver's words before the mask: with the password "password",
	// the masked text says "**** authentication failed", which nothing
	// recognises (F74).
	f, ok := explain(msg, out, conn)
	return &scrubbedError{text: out, failure: f, understood: ok}
}

// scrubbedError is a driver's error with the secrets masked, and what it meant
// before they were. The original text is not kept: anything that prints the
// error structurally would print the password with it.
type scrubbedError struct {
	text       string
	failure    ConnectFailure
	understood bool
}

func (e *scrubbedError) Error() string { return e.text }

// millis renders a duration the way statement_timeout / LOCK_TIMEOUT want it.
func millis(d time.Duration) string {
	return strconv.FormatInt(d.Milliseconds(), 10)
}
