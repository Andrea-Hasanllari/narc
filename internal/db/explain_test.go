package db

import (
	"errors"
	"strings"
	"testing"
)

// F56: a failure to connect says which layer refused, with the driver's line
// that decided it — never the password, never a TLS line for an auth failure.
func TestExplainConnect(t *testing.T) {
	pgMulti := "connect: failed to connect to `user=app database=orders`:\n" +
		"\t[::1]:5432 (db): tls error: server refused TLS connection\n" +
		"\t[::1]:5432 (db): failed SASL auth: FATAL: password authentication failed for user \"app\" (SQLSTATE 28P01)"
	for _, tc := range []struct {
		name, conn, err, what, detail string
	}{
		{"auth after a TLS line", "postgres://app:hunter2@db:5432/orders", pgMulti,
			"refused the credentials", "password authentication failed"},
		{"refused", "postgres://app@db:5999/orders",
			"connect: failed to connect to `user=app database=orders`:\n\t[::1]:5999 (db): dial error: dial tcp [::1]:5999: connect: connection refused",
			"nothing is listening at db:5999", "connection refused"},
		{"no database", "postgres://app@db/orders",
			"connect: FATAL: database \"orders\" does not exist (SQLSTATE 3D000)",
			"database named in the connection string does not exist", "3d000"},
		{"no role", "postgres://ghost@db/orders",
			"connect: FATAL: role \"ghost\" does not exist (SQLSTATE 28000)",
			"user in the connection string does not exist", "role"},
		{"mysql auth", "u:hunter2@tcp(db:3306)/x",
			"connect: Error 1045 (28000): Access denied for user 'u'@'10.0.0.2' (using password: YES)",
			"refused the credentials", "Access denied"},
		{"mssql login", "sqlserver://sa:hunter2@db:1433",
			"connect: mssql: login error: Login failed for user 'sa'.",
			"refused the credentials", "Login failed"},
		{"full", "postgres://app@db/orders",
			"connect: FATAL: sorry, too many clients already (SQLSTATE 53300)",
			"out of connection slots", "53300"},
		{"no route", "postgres://app@10.9.9.9/orders",
			"connect: dial tcp 10.9.9.9:5432: connect: no route to host",
			"no route to 10.9.9.9", "no route"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, ok := ExplainConnect(errors.New(tc.err), tc.conn)
			if !ok {
				t.Fatalf("not recognised: %s", tc.err)
			}
			if !strings.Contains(f.What, tc.what) {
				t.Errorf("what = %q, want %q in it", f.What, tc.what)
			}
			if !strings.Contains(strings.ToLower(f.Detail), strings.ToLower(tc.detail)) {
				t.Errorf("detail = %q, want the line with %q", f.Detail, tc.detail)
			}
			for _, s := range []string{f.What, f.Fix, f.Detail} {
				if strings.Contains(s, "hunter2") {
					t.Errorf("the password leaked: %q", s)
				}
			}
		})
	}
	if _, ok := ExplainConnect(errors.New("something new"), "postgres://db/x"); ok {
		t.Error("an unknown error was explained")
	}
}
