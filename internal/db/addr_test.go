package db

import "testing"

// F134: a named instance without a port is found by asking the server.
func TestUnportedInstance(t *testing.T) {
	for dsn, want := range map[string]string{
		"sqlserver://u:p@db1.example/SALES":        "SALES",
		"sqlserver://u:p@db1.example:50123/SALES":  "",
		"sqlserver://u:p@db1.example?database=app": "",
		`server=db1.example\SALES;user id=u`:       "SALES",
		`server=db1.example\SALES;port=50123`:      "",
		"server=db1.example,1444;user id=u":        "",
		"postgres://u:p@db1.example/SALES":         "",
		"mysql://u:p@db1.example/SALES":            "",
	} {
		if got := UnportedInstance(dsn); got != want {
			t.Errorf("%s: %q, want %q", dsn, got, want)
		}
		if h, _, ok := ServerAddr(dsn); !ok || h != "db1.example" {
			t.Errorf("%s: host %q %v", dsn, h, ok)
		}
	}
}
