package conns

import (
	"strings"
	"testing"
)

// synReport is one client process with n SYN_SENT sockets to addr:port.
func synReport(n int, addr string, port int) *Report {
	r := &Report{}
	for i := 0; i < n; i++ {
		r.Sockets = append(r.Sockets, Socket{Proto: "tcp", State: "SYN_SENT",
			RemoteAddr: addr, RemotePort: port, LocalPort: 40000 + i, PID: 77, Process: "client"})
	}
	r.local = func(a string) bool { return a == "127.0.0.1" || a == "10.0.0.5" }
	return r
}

func onlyPressure(t *testing.T, r *Report) ProcPressure {
	t.Helper()
	if len(r.Pressure) != 1 {
		t.Fatalf("want one pressured process, got %+v", r.Pressure)
	}
	return r.Pressure[0]
}

// BUG-11: a full local listener is named, not the route.
func TestSynSentToFullLocalListener(t *testing.T) {
	r := synReport(25, "10.0.0.5", 8090)
	r.listeners = []Socket{{Proto: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: 8090, RxQueue: 2, TxQueue: 1, PID: 9, Process: "server"}}
	r.analyze(DefaultOptions())
	p := onlyPressure(t, r)
	if p.Flags[0] != "syn-sent-local" || p.LocalPort != 8090 {
		t.Fatalf("flags %v port %d", p.Flags, p.LocalPort)
	}
	for _, want := range []string{"server(9) on :8090", "full accept queue", "accept()"} {
		if !strings.Contains(p.Remedy, want) {
			t.Errorf("remedy %q lacks %q", p.Remedy, want)
		}
	}
	if strings.Contains(p.Remedy, "route") || strings.Contains(strings.Join(r.Flags, " "), "path likely broken") {
		t.Errorf("still blames the network: %q / %v", p.Remedy, r.Flags)
	}
}

func TestSynSentToLocalPortNobodyAnswers(t *testing.T) {
	r := synReport(25, "127.0.0.1", 9)
	r.analyze(DefaultOptions())
	p := onlyPressure(t, r)
	if p.Flags[0] != "syn-sent-local" || !strings.Contains(p.Remedy, "firewall") {
		t.Errorf("flags %v remedy %q", p.Flags, p.Remedy)
	}
}

func TestSynSentRemoteIsStillAStorm(t *testing.T) {
	r := synReport(25, "203.0.113.7", 443)
	r.analyze(DefaultOptions())
	p := onlyPressure(t, r)
	if p.Flags[0] != "syn-sent-storm" || !strings.Contains(p.Remedy, "route") {
		t.Errorf("flags %v remedy %q", p.Flags, p.Remedy)
	}
}

// A minority of local targets does not turn a remote outage into a local one.
func TestSynSentMostlyRemote(t *testing.T) {
	r := synReport(25, "203.0.113.7", 443)
	for i := 0; i < 5; i++ {
		r.Sockets[i].RemoteAddr = "127.0.0.1"
	}
	r.analyze(DefaultOptions())
	if p := onlyPressure(t, r); p.Flags[0] != "syn-sent-storm" {
		t.Errorf("flags %v", p.Flags)
	}
}
