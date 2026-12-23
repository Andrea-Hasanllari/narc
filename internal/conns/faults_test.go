package conns

import (
	"strings"
	"testing"
)

// F132: ports used up by sockets in TIME_WAIT, which no process owns.
func TestFaultsOfTheWholeHost(t *testing.T) {
	r := &Report{}
	for range 5000 {
		r.Sockets = append(r.Sockets, Socket{Proto: "tcp", State: "TIME_WAIT", RemoteAddr: "192.0.2.1"})
	}
	r.analyze(DefaultOptions())
	fs := r.Faults()
	if len(fs) != 1 || fs[0].Broken || fs[0].Title != "time-wait: 5000 sockets" || !strings.Contains(fs[0].Remedy, "ip_local_port_range") {
		t.Errorf("got %+v", fs)
	}
}

func TestEachFaultHasItsOwnRemedy(t *testing.T) {
	o := DefaultOptions()
	r := &Report{}
	for range o.CloseWait {
		r.Sockets = append(r.Sockets, Socket{Proto: "tcp", State: "CLOSE_WAIT", PID: 7, Process: "app", RemoteAddr: "192.0.2.1"})
	}
	for range o.SynSent {
		r.Sockets = append(r.Sockets, Socket{Proto: "tcp", State: "SYN_SENT", PID: 7, Process: "app", RemoteAddr: "192.0.2.2"})
	}
	for range 2 {
		r.Sockets = append(r.Sockets, Socket{State: "ESTABLISHED", RemoteAddr: "192.0.2.3", Flags: []string{"dead-peer"}})
	}
	r.analyze(o)
	fs := r.Faults()
	if len(fs) != 3 {
		t.Fatalf("got %+v", fs)
	}
	for i, want := range []struct {
		broken        bool
		title, remedy string
	}{
		{false, "half-open", "keepalive"},
		{true, "CLOSE_WAIT", "restart"},
		{true, "SYN_SENT", "firewall"},
	} {
		if f := fs[i]; f.Broken != want.broken || !strings.Contains(f.Title, want.title) || !strings.Contains(f.Remedy, want.remedy) {
			t.Errorf("%d: %+v", i, f)
		}
	}
}
