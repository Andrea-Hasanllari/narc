package why

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

// F77: a second walk given the first one's refusal says it again and does not
// log in.
func TestRefusedLoginIsNotTriedAgain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var logins atomic.Int32
	go func() { // a Postgres that refuses everyone
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 1024)
				n, _ := c.Read(buf)
				if !strings.Contains(string(buf[:n]), "user\x00") {
					return // the walk's other probes
				}
				logins.Add(1)
				body := "SFATAL\x00C28P01\x00Mpassword authentication failed for user \"u\"\x00\x00"
				c.Write(append([]byte{'E', 0, 0, 0, byte(len(body) + 4)}, body...))
			}()
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	opts := DefaultOptions()
	opts.NoPath, opts.NoSelf = true, true
	opts.DSN = "postgres://u:hunter2@" + addr.String() + "/x?sslmode=disable"
	target := Target{Host: "127.0.0.1", Port: addr.Port}

	first := Run(context.Background(), target, opts)
	after := logins.Load()
	if after == 0 || first.LoginRefused == nil || first.Culprit != LayerDep {
		t.Fatalf("first walk: %d logins, refusal kept: %v, culprit %q", after, first.LoginRefused != nil, first.Culprit)
	}
	opts.LoginRefused = first.LoginRefused
	second := Run(context.Background(), target, opts)
	if logins.Load() != after {
		t.Error("the second walk logged in again")
	}
	if second.Answer() != first.Answer() || second.LoginRefused == nil {
		t.Errorf("the answer changed though nothing did: %s, then %s", first.Answer(), second.Answer())
	}
}
