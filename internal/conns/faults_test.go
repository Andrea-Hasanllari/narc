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
		l := listen("0.0.0.0", 9, "app")
		l.RxQueue, l.TxQueue = 10, 9
		r := &Report{listeners: []Socket{l}}
		for range o.CloseWait {
			r.Sockets = append(r.Sockets, Socket{Proto: "tcp", State: "CLOSE_WAIT", LocalAddr: "192.0.2.10", LocalPort: 80, RemoteAddr: "192.0.2.1", Info: &TCPInfo{LastAckRecv: waited}})
		}
		r.again = func() map[[2]string]bool { return stillWaiting(r.Sockets) }
		r.analyze(o)
		fs := r.Faults()
		if len(fs) != 1 || fs[0].Broken != broken || !strings.Contains(fs[0].Title, "app(9) on :80") ||
			strings.Contains(fs[0].Title, "leak") || !strings.Contains(fs[0].Remedy, "kill 9") {
			t.Errorf("waited %d ms: %+v", waited, fs)
		}
	}
}

// stuck is a report in which ten clients of 192.0.2.10:80 gave up 9 s ago.
func stuck(listeners ...Socket) *Report {
	r := &Report{listeners: listeners}
	for i := range DefaultOptions().CloseWait {
		r.Sockets = append(r.Sockets, Socket{Proto: "tcp", State: "CLOSE_WAIT", LocalAddr: "192.0.2.10", LocalPort: 80,
			RemoteAddr: "192.0.2.1", RemotePort: 40000 + i, Info: &TCPInfo{LastAckRecv: 9000}})
	}
	r.again = func() map[[2]string]bool { return stillWaiting(r.Sockets) }
	return r
}

func listen(addr string, pid int, name string) Socket {
	return Socket{Proto: "tcp", State: "LISTEN", LocalAddr: addr, LocalPort: 80, PID: pid, Process: name}
}

// F164: the first listener on the port was named, with a "kill", also when it
// was a healthy one on another address.
func TestTheServiceThatDoesNotAcceptIsTheRightOne(t *testing.T) {
	healthy, bad := listen("192.0.2.9", 8, "healthy"), listen("192.0.2.10", 9, "bad")
	for name, tc := range map[string]struct {
		ls         []Socket
		title      string
		remedy, no string
	}{
		"its own address":          {[]Socket{healthy, bad}, "bad(9) on 192.0.2.10:80", "kill 9", "kill 8"},
		"before the wildcard":      {[]Socket{listen("0.0.0.0", 8, "healthy"), bad}, "bad(9)", "kill 9", "kill 8"},
		"the wildcard":             {[]Socket{healthy, listen("0.0.0.0", 9, "bad")}, "bad(9) on :80", "kill 9", "kill 8"},
		"the IPv6 wildcard":        {[]Socket{listen("::1", 8, "healthy"), listen("::", 9, "bad")}, "bad(9) on :80", "kill 9", "kill 8"},
		"two workers on one port":  {[]Socket{bad, listen("192.0.2.10", 8, "bad")}, "the service on 192.0.2.10:80", "ss -lntp", "kill"},
		"only another address":     {[]Socket{healthy}, "the service on 192.0.2.10:80", "ss -lntp", "kill"},
		"systemd, for a unit":      {[]Socket{listen("192.0.2.10", 1, "systemd")}, "that systemd listens for", "list-sockets", "kill"},
		"the first of a container": {[]Socket{listen("192.0.2.10", 1, "app")}, "app(1)", "restart its container", "kill"},
	} {
		r := stuck(tc.ls...)
		r.analyze(DefaultOptions())
		fs := r.Faults()
		if len(fs) != 1 || !strings.Contains(fs[0].Title, tc.title) || !strings.Contains(fs[0].Remedy, tc.remedy) || strings.Contains(fs[0].Remedy, tc.no) {
			t.Errorf("%s: %+v", name, fs)
		}
	}
}

// F165: a queue that moves belongs to a service that is slow, not stuck.
func TestASlowServiceIsNotStuck(t *testing.T) {
	r := stuck(listen("0.0.0.0", 9, "app"))
	for name, again := range map[string]func() map[[2]string]bool{
		"one was accepted":  func() map[[2]string]bool { return stillWaiting(r.Sockets[1:]) },
		"no second look":    func() map[[2]string]bool { return nil },
		"nothing to ask it": nil,
	} {
		r := stuck(r.listeners...)
		r.again = again
		r.analyze(DefaultOptions())
		if fs := r.Faults(); len(fs) != 1 || fs[0].Broken || !strings.Contains(fs[0].Title, "is slow to accept") {
			t.Errorf("%s: %+v", name, fs)
		}
	}
}

// A service that works 5 s on each client accepts nobody in 3 s, and was CRITICAL
// with a "kill". Only a full queue is an outage by itself.
func TestABusyServiceIsNotAnOutage(t *testing.T) {
	for name, tc := range map[string]struct {
		waiting, limit int
		broken         bool
	}{
		"room in the queue": {10, 64, false},
		"the last place":    {10, 10, false},
		"full":              {11, 10, true},
		"no limit known":    {11, 0, false},
	} {
		l := listen("0.0.0.0", 9, "app")
		l.RxQueue, l.TxQueue = tc.waiting, tc.limit
		r := stuck(l)
		r.analyze(DefaultOptions())
		fs := r.Faults()
		if len(fs) != 1 || fs[0].Broken != tc.broken || !strings.Contains(fs[0].Remedy, "overloaded") {
			t.Errorf("%s: %+v", name, fs)
		}
	}
}

// Two workers share the address, and only the one listed first was looked at.
func TestOneFullQueueOfTwoWorkersCounts(t *testing.T) {
	healthy, full := listen("0.0.0.0", 8, "app"), listen("0.0.0.0", 9, "app")
	healthy.TxQueue = 64
	full.RxQueue, full.TxQueue = 3, 2
	for _, ls := range [][]Socket{{healthy, full}, {full, healthy}} {
		r := stuck(ls...)
		r.Sockets = r.Sockets[:3]
		r.analyze(DefaultOptions())
		if fs := r.Faults(); len(fs) != 1 || !fs[0].Broken || strings.Contains(fs[0].Remedy, "kill") {
			t.Errorf("%s first: %+v", ls[0].Process, fs)
		}
	}
}

// Fifteen clients in the few milliseconds between two batches were a warning.
func TestAQueueOfNewClientsIsNoFlag(t *testing.T) {
	for waited, want := range map[uint32]int{200: 0, 1500: 1} {
		r := stuck(listen("0.0.0.0", 9, "app"))
		for i := range r.Sockets {
			r.Sockets[i].State, r.Sockets[i].Info = "ESTABLISHED", &TCPInfo{LastAckRecv: waited}
		}
		r.analyze(DefaultOptions())
		if fs := r.Faults(); len(fs) != want {
			t.Errorf("waited %d ms: %+v", waited, fs)
		}
	}
}

// SYNs to this host's own port were sent to look at the network when narc could
// not see whose they are.
func TestHiddenSYNsToThisHostNameItsListener(t *testing.T) {
	full := listen("0.0.0.0", 9, "app")
	full.RxQueue, full.TxQueue = 5, 5
	r := &Report{listeners: []Socket{full}, local: func(a string) bool { return a == "192.0.2.10" }}
	for range DefaultOptions().SynSent {
		r.Sockets = append(r.Sockets, Socket{Proto: "tcp", State: "SYN_SENT", RemoteAddr: "192.0.2.10", RemotePort: 80})
	}
	r.analyze(DefaultOptions())
	if fs := r.Faults(); len(fs) != 1 || !strings.Contains(fs[0].Remedy, "app(9) on :80 has a full accept queue") {
		t.Errorf("got %+v", fs)
	}
}

// Six stuck services had six second looks, one after the other, and the time ran
// out after the first.
func TestOneSecondLookIsEnoughForAll(t *testing.T) {
	l := listen("0.0.0.0", 9, "app")
	l.RxQueue, l.TxQueue = 10, 9
	r := stuck(l)
	for _, s := range r.Sockets {
		s.LocalPort = 81
		r.Sockets = append(r.Sockets, s)
	}
	looks := 0
	r.again = func() map[[2]string]bool { looks++; return stillWaiting(r.Sockets) }
	r.analyze(DefaultOptions())
	if fs := r.Faults(); looks != 1 || len(fs) != 2 || !fs[0].Broken || !strings.Contains(fs[1].Title, "accepted no client in 3s") {
		t.Errorf("%d looks: %+v", looks, fs)
	}
}

// F172: clients that still wait count, and a short queue is full with few.
func TestAFullQueueOfPatientClientsIsAStuckService(t *testing.T) {
	l := listen("0.0.0.0", 9, "app")
	l.RxQueue, l.TxQueue = 10, 9
	r := stuck(l)
	for i := range r.Sockets {
		r.Sockets[i].State = "ESTABLISHED"
	}
	r.analyze(DefaultOptions())
	if fs := r.Faults(); len(fs) != 1 || !fs[0].Broken || !strings.Contains(fs[0].Title, "still wait") {
		t.Errorf("patient: %+v", fs)
	}
	for limit, want := range map[int]int{2: 1, 100: 0} {
		l.RxQueue, l.TxQueue = 3, limit
		r = stuck(l)
		r.Sockets = r.Sockets[:3]
		r.analyze(DefaultOptions())
		if fs := r.Faults(); len(fs) != want {
			t.Errorf("3 of %d: %+v", limit, fs)
		}
	}
}
