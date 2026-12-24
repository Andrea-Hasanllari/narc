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

// F150: sockets of a process narc may not see were left out: "no leaks".
func TestALeakIsReportedWithoutItsOwner(t *testing.T) {
	o := DefaultOptions()
	many := func(n int, s Socket) (out []Socket) {
		for range n {
			out = append(out, s)
		}
		return out
	}
	served := Socket{Proto: "tcp", State: "CLOSE_WAIT", LocalPort: 5432, RemoteAddr: "192.0.2.1", RemotePort: 40000, Inode: 7}
	unit := served
	unit.Unit, unit.cgroupPath = "app.service", "/system.slice/app.service"
	calling := Socket{Proto: "tcp", State: "SYN_SENT", LocalPort: 40001, RemoteAddr: "192.0.2.2", RemotePort: 443}
	for _, tc := range []struct {
		name          string
		sockets       []Socket
		title, remedy string // none: nothing to report
	}{
		{"by its port", many(o.CloseWait, served), "the service on :5432 is leaking", "sudo narc conns"},
		{"by its unit", many(o.CloseWait, unit), "app.service is leaking", "systemctl restart app.service"},
		{"by its peer", many(o.SynSent, calling), "calling 192.0.2.2:443", "narc why 192.0.2.2:443"},
		{"a few are normal", append(many(o.CloseWait-1, served), many(o.SynSent-1, calling)...), "", ""},
	} {
		r := &Report{Sockets: tc.sockets, listeners: []Socket{{Proto: "tcp", State: "LISTEN", LocalPort: 5432}}}
		r.analyze(o)
		fs := r.Faults()
		if tc.title == "" {
			if len(fs) != 0 || len(r.Flags) != 0 {
				t.Errorf("%s: %+v", tc.name, fs)
			}
			continue
		}
		if len(fs) != 1 || !fs[0].Broken || !strings.Contains(fs[0].Title, tc.title) || !strings.Contains(fs[0].Remedy, tc.remedy) {
			t.Errorf("%s: %+v", tc.name, fs)
		}
	}
}

// F158: nobody has accepted these, so no process leaks them and root names none.
func TestAServiceThatStoppedAcceptingIsNotALeak(t *testing.T) {
	o := DefaultOptions()
	for waited, broken := range map[uint32]bool{200: false, 9000: true} {
		r := &Report{listeners: []Socket{{Proto: "tcp", State: "LISTEN", LocalPort: 80, PID: 9, Process: "app"}}}
		for range o.CloseWait {
			r.Sockets = append(r.Sockets, Socket{Proto: "tcp", State: "CLOSE_WAIT", LocalPort: 80, RemoteAddr: "192.0.2.1", Info: &TCPInfo{LastAckRecv: waited}})
		}
		r.analyze(o)
		fs := r.Faults()
		if len(fs) != 1 || fs[0].Broken != broken || !strings.Contains(fs[0].Title, "app(9) on :80") ||
			strings.Contains(fs[0].Title, "leak") || !strings.Contains(fs[0].Remedy, "kill 9") {
			t.Errorf("waited %d ms: %+v", waited, fs)
		}
	}
}
