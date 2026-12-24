package why

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/db"
	"github.com/Andrea-Hasanllari/narc/internal/hostdetail"
	"github.com/Andrea-Hasanllari/narc/internal/path"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in       string
		wantHost string
		wantPort int
		wantAddr bool
		wantErr  bool
	}{
		{in: "db-prod.corp.lan:5432", wantHost: "db-prod.corp.lan", wantPort: 5432},
		{in: "db-prod", wantHost: "db-prod"},
		{in: "10.0.0.5", wantHost: "10.0.0.5", wantAddr: true},
		{in: "10.0.0.5:443", wantHost: "10.0.0.5", wantPort: 443, wantAddr: true},
		{in: "[::1]:443", wantHost: "::1", wantPort: 443, wantAddr: true},
		{in: "::1", wantHost: "::1", wantAddr: true},
		{in: "  host:22  ", wantHost: "host", wantPort: 22},

		// A pasted URL should work rather than being read as host "https".
		{in: "https://api.internal", wantHost: "api.internal", wantPort: 443},
		{in: "http://api.internal", wantHost: "api.internal", wantPort: 80},
		{in: "postgres://db-prod", wantHost: "db-prod", wantPort: 5432},
		{in: "https://api.internal:8443", wantHost: "api.internal", wantPort: 8443},
		{in: "https://api.internal/", wantHost: "api.internal", wantPort: 443},
		// An unknown scheme leaves the port unset rather than guessing.
		{in: "gopher://host", wantHost: "host"},

		// Who logs in is not part of where it is (F102).
		{in: "postgres://app:s3cret@db-prod:5433/app", wantHost: "db-prod", wantPort: 5433},
		{in: "postgres://app:s3@cret@db-prod/app?x=a@b", wantHost: "db-prod", wantPort: 5432},
		{in: "https://bob:s3cret@api.internal/", wantHost: "api.internal", wantPort: 443},
		{in: "https://api.internal/@bob", wantHost: "api.internal", wantPort: 443},
		{in: "mysql://root:s3cret@[::1]/db", wantHost: "::1", wantPort: 3306, wantAddr: true},
		{in: "root@10.0.0.5", wantHost: "10.0.0.5", wantAddr: true},

		{in: "", wantErr: true},
		{in: "host:0", wantErr: true},
		{in: "host:70000", wantErr: true},
		{in: "host:notaport", wantErr: true},
		{in: "some host", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ParseTarget(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseTarget(%q) = %+v, want an error", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseTarget(%q): %v", tc.in, err)
			}
			if got.Host != tc.wantHost || got.Port != tc.wantPort || got.IsAddr != tc.wantAddr {
				t.Errorf("ParseTarget(%q) = %+v, want host=%q port=%d addr=%v",
					tc.in, got, tc.wantHost, tc.wantPort, tc.wantAddr)
			}
		})
	}
}

// An error about a pasted URL is printed, and mailed by cron (F102).
func TestParseTargetErrorsKeepThePassword(t *testing.T) {
	for _, in := range []string{
		"postgres://app:s3/cret@db:5432/app", "postgres://app:s3#cret@db/app", "mysql://root:12/cret@db/app",
		"https://bob:s3cret@db:cret/", "bob:s3cret@db:99999", "bob:s3cret@some host",
	} {
		_, err := ParseTarget(in)
		if err == nil {
			t.Errorf("ParseTarget(%q) should be refused", in)
			continue
		}
		for _, secret := range []string{"s3", "cret", "12"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("ParseTarget(%q): the error holds a piece of the password: %v", in, err)
			}
		}
	}
}

// classify is the diagnostic core: it decides which of L3 and L4 is the culprit
// from the same evidence a human would weigh. Every row here is a real
// situation, and getting one wrong sends someone to the wrong team.
func TestClassify(t *testing.T) {
	const port = 5432
	tests := []struct {
		name    string
		ev      evidence
		wantL3  Status
		wantL4  Status
		l3Match string // substring the L3 detail/title must contain
		l4Match string
	}{
		{
			name:    "everything answers",
			ev:      evidence{icmpOK: true, icmpAvailable: true, rtt: 800 * time.Microsecond, tcpOpen: true},
			wantL3:  OK,
			wantL4:  OK,
			l4Match: "open",
		},
		{
			// A completed handshake proves the path, so filtered ICMP must not be
			// reported as a network problem.
			name:    "ICMP filtered but TCP connects — L3 is proven fine",
			ev:      evidence{icmpAvailable: true, tcpOpen: true},
			wantL3:  OK,
			wantL4:  OK,
			l3Match: "TCP handshake completed",
		},
		{
			// A refusal is an answer: the host is up. This is the service's fault.
			name:    "connection refused — host up, nothing listening",
			ev:      evidence{icmpAvailable: true, tcpRefused: true},
			wantL3:  OK,
			wantL4:  Broken,
			l3Match: "refused",
			l4Match: "nothing is listening",
		},
		{
			name:    "refused while ICMP also answers",
			ev:      evidence{icmpOK: true, icmpAvailable: true, tcpRefused: true},
			wantL3:  OK,
			wantL4:  Broken,
			l3Match: "the host is up",
			l4Match: "nothing is listening",
		},
		{
			// Silence on the port but a live host: that's a firewall.
			name:    "port silent, host pings — filtered",
			ev:      evidence{icmpOK: true, icmpAvailable: true},
			wantL3:  OK,
			wantL4:  Broken,
			l4Match: "filtered",
		},
		{
			name:   "nothing answers at all — the host is unreachable",
			ev:     evidence{icmpAvailable: true},
			wantL3: Broken,
			wantL4: Unreached,
		},
		{
			// The trap. narc could not send ICMP, so it cannot tell "host down"
			// from "port blocked" and must not pretend otherwise.
			name:    "no ICMP capability and a silent port — narc must not guess",
			ev:      evidence{icmpAvailable: false},
			wantL3:  Skipped,
			wantL4:  Broken,
			l3Match: "can't send ICMP",
			l4Match: "can't tell filtered from unreachable",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l3, l4 := classify(tc.ev, port)
			if l3.Status != tc.wantL3 {
				t.Errorf("L3 = %v, want %v (%s)", l3.Status, tc.wantL3, layerText(l3))
			}
			if l4.Status != tc.wantL4 {
				t.Errorf("L4 = %v, want %v (%s)", l4.Status, tc.wantL4, layerText(l4))
			}
			if tc.l3Match != "" && !strings.Contains(layerText(l3), tc.l3Match) {
				t.Errorf("L3 text %q should contain %q", layerText(l3), tc.l3Match)
			}
			if tc.l4Match != "" && !strings.Contains(layerText(l4), tc.l4Match) {
				t.Errorf("L4 text %q should contain %q", layerText(l4), tc.l4Match)
			}
		})
	}
}

// A broken layer must always carry a remedy — the invariant inherited from
// doctor. A row that says "this is broken" and nothing else is what this whole
// design exists to avoid.
func TestBrokenLayersAlwaysCarryARemedy(t *testing.T) {
	cases := []evidence{
		{icmpAvailable: true, tcpRefused: true},
		{icmpOK: true, icmpAvailable: true},
		{icmpAvailable: true},
		{icmpAvailable: false},
	}
	for _, ev := range cases {
		l3, l4 := classify(ev, 443)
		for _, l := range []Layer{l3, l4} {
			if l.Status != Broken {
				continue
			}
			if l.Finding == nil {
				t.Errorf("%s is Broken with no finding (evidence %+v)", l.Name, ev)
				continue
			}
			if strings.TrimSpace(l.Finding.Remedy) == "" {
				t.Errorf("%s is Broken with an empty remedy (evidence %+v)", l.Name, ev)
			}
		}
	}
}

func layerText(l Layer) string {
	s := l.Detail
	if l.Finding != nil {
		s += " " + l.Finding.Title + " " + l.Finding.Remedy
	}
	return s + " " + l.Verdict
}

// rootBlocker must name the session at the head of the lock graph, not whichever
// edge happened to come first. Real pile-ups serialise into a chain, and the
// naive "count direct edges" answer reports the root as holding one session when
// it is holding the whole queue.
func TestRootBlocker(t *testing.T) {
	tests := []struct {
		name        string
		chains      []db.BlockingChain
		wantPID     int
		wantHolding int
		wantCyclic  bool
	}{
		{
			name:   "no blocking",
			chains: nil,
		},
		{
			name:        "one edge",
			chains:      []db.BlockingChain{{BlockerPID: 10, BlockedPID: 11}},
			wantPID:     10,
			wantHolding: 1,
		},
		{
			// The shape a real Postgres pile-up produced: 99 → 101 → {103,105},
			// 103 → 105. Counting direct edges would say 99 holds 1; it holds 3.
			name: "serialised chain — the root holds the whole queue",
			chains: []db.BlockingChain{
				{BlockerPID: 99, BlockedPID: 101},
				{BlockerPID: 101, BlockedPID: 103},
				{BlockerPID: 101, BlockedPID: 105},
				{BlockerPID: 103, BlockedPID: 105},
			},
			wantPID:     99,
			wantHolding: 3,
		},
		{
			name: "star — one blocker, several waiters",
			chains: []db.BlockingChain{
				{BlockerPID: 7, BlockedPID: 8},
				{BlockerPID: 7, BlockedPID: 9},
				{BlockerPID: 7, BlockedPID: 10},
			},
			wantPID:     7,
			wantHolding: 3,
		},
		{
			name: "two independent roots — the wider one wins",
			chains: []db.BlockingChain{
				{BlockerPID: 1, BlockedPID: 2},
				{BlockerPID: 5, BlockedPID: 6},
				{BlockerPID: 5, BlockedPID: 7},
			},
			wantPID:     5,
			wantHolding: 2,
		},
		{
			// Every blocker is itself blocked: a deadlock, with no innocent root
			// to spare. Must terminate, and must say what it is.
			name: "cycle — deadlock, no root",
			chains: []db.BlockingChain{
				{BlockerPID: 1, BlockedPID: 2},
				{BlockerPID: 2, BlockedPID: 3},
				{BlockerPID: 3, BlockedPID: 1},
			},
			wantPID:     1,
			wantHolding: 3,
			wantCyclic:  true,
		},
		{
			name: "self-block is still a cycle and must not hang",
			chains: []db.BlockingChain{
				{BlockerPID: 4, BlockedPID: 4},
			},
			wantPID:     4,
			wantHolding: 1,
			wantCyclic:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			var pid, holding int
			var cyclic bool
			go func() {
				defer close(done)
				pid, holding, cyclic = rootBlocker(tc.chains)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("rootBlocker did not terminate — a cycle was walked forever")
			}
			if pid != tc.wantPID || holding != tc.wantHolding || cyclic != tc.wantCyclic {
				t.Errorf("rootBlocker = (pid %d, holding %d, cyclic %v), want (%d, %d, %v)",
					pid, holding, cyclic, tc.wantPID, tc.wantHolding, tc.wantCyclic)
			}
		})
	}
}

// Reporting a different server's health as the target's would be the worst bug
// this command can have: confident, precise and wrong. The guard depends on
// pulling the address out of all three DSN grammars narc accepts.
func TestDSNHostPort(t *testing.T) {
	tests := []struct {
		name     string
		dsn      string
		wantHost string
		wantPort int
		wantOK   bool
	}{
		{name: "url", dsn: "postgres://user:pass@db-prod:5432/app?sslmode=require", wantHost: "db-prod", wantPort: 5432, wantOK: true},
		{name: "url without port", dsn: "postgres://user:pass@db-prod/app", wantHost: "db-prod", wantPort: 5432, wantOK: true},
		// A password containing '@' must not be mistaken for the host separator.
		{name: "password with an at-sign", dsn: "postgres://user:p@ss@db-prod:5432/app", wantHost: "db-prod", wantPort: 5432, wantOK: true},
		{name: "mysql native", dsn: "user:pass@tcp(mysql-1:3306)/app", wantHost: "mysql-1", wantPort: 3306, wantOK: true},
		{name: "mssql ado", dsn: "server=sqlbox;user id=sa;password=x;port=1433", wantHost: "sqlbox", wantPort: 1433, wantOK: true},
		{name: "mssql host,port", dsn: "server=sqlbox,1433;user id=sa", wantHost: "sqlbox", wantPort: 1433, wantOK: true},
		{name: "libpq keyvalue", dsn: "host=pg1 port=5432 user=narc", wantHost: "pg1", wantPort: 5432, wantOK: true},
		{name: "ipv6 url", dsn: "postgres://user@[::1]:5432/app", wantHost: "::1", wantPort: 5432, wantOK: true},
		{name: "postgres host in the query", dsn: "postgres:///app?host=pg2", wantHost: "pg2", wantPort: 5432, wantOK: true},
		{name: "postgres host overridden", dsn: "postgres://u:p@pg1/app?host=pg2&port=6432", wantHost: "pg2", wantPort: 6432, wantOK: true},
		{name: "postgres with two servers", dsn: "postgres://pg1,pg2/app", wantOK: false},
		{name: "mysql url without port", dsn: "mysql://u:p@my1/app", wantHost: "my1", wantPort: 3306, wantOK: true},
		{name: "nonsense", dsn: "not-a-dsn", wantOK: false},
		{name: "empty", dsn: "", wantOK: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host, port, ok := dsnHostPort(tc.dsn)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (host %q port %d)", ok, tc.wantOK, host, port)
			}
			if !ok {
				return
			}
			if host != tc.wantHost || port != tc.wantPort {
				t.Errorf("= (%q, %d), want (%q, %d)", host, port, tc.wantHost, tc.wantPort)
			}
		})
	}
}

func TestSameHost(t *testing.T) {
	tests := []struct {
		dsnHost, target, targetIP string
		want                      bool
	}{
		{"db-prod", "db-prod", "10.0.0.5", true},
		{"10.0.0.5", "db-prod", "10.0.0.5", true},         // DSN by address, target by name
		{"localhost", "127.0.0.1", "127.0.0.1", true},     // the same server, spelled differently
		{"127.0.0.1", "localhost", "127.0.0.1", true},     //
		{"::1", "localhost", "::1", true},                 //
		{"db-prod.corp.lan", "db-prod", "10.0.0.5", true}, // FQDN vs short name
		{"db-prod", "db-prod.corp.lan", "10.0.0.5", true}, //
		{"DB-PROD", "db-prod", "10.0.0.5", true},          // case
		{"db-replica", "db-prod", "10.0.0.5", false},      // a different server
		{"10.0.0.6", "db-prod", "10.0.0.5", false},        //
		{"localhost", "db-prod", "10.0.0.5", false},       //
		{"10.0.0.5", "10.9.9.9", "10.9.9.9", false},       // F112: alike up to the first dot
		{"db.one.example", "db.two.example", "192.0.2.9", false},
		{"10", "10.9.9.9", "10.9.9.9", false},
		{"127.9.9.9", "localhost", "127.0.0.1", false},
		{"/var/run/postgresql", "localhost", "127.0.0.1", true},
	}
	for _, tc := range tests {
		got := sameHost(tc.dsnHost, tc.target, tc.targetIP)
		if got != tc.want {
			t.Errorf("sameHost(%q, %q, %q) = %v, want %v", tc.dsnHost, tc.target, tc.targetIP, got, tc.want)
		}
	}
}

// The verdict must name the *first* broken layer, because everything after it is
// a symptom. Reporting the deepest one would blame the database for a dead route.
func TestVerdictNamesTheFirstBrokenLayer(t *testing.T) {
	broken := func(name string) Layer { return Layer{Name: name, Status: Broken} }

	r := &Report{Target: "db:5432", Layers: []Layer{
		{Name: LayerDNS, Status: OK},
		broken(LayerL3),
		broken(LayerL4), // a symptom of L3, not a second problem
		{Name: LayerTLS, Status: Unreached},
	}}
	culprit, sentence := verdict(r)
	if culprit != LayerL3 {
		t.Errorf("culprit = %q, want %q", culprit, LayerL3)
	}
	if !strings.Contains(sentence, "the network") {
		t.Errorf("verdict %q should blame the network", sentence)
	}

	// A layer's own sentence wins over the generic one for its name, because only
	// the probe knows which failure of that layer happened.
	r = &Report{Target: "db:5432", Layers: []Layer{
		{Name: LayerL3, Status: OK},
		{Name: LayerL4, Status: Broken, Verdict: "a firewall is dropping it."},
	}}
	if _, s := verdict(r); s != "a firewall is dropping it." {
		t.Errorf("verdict = %q, want the layer's own sentence", s)
	}

	// SELF is judged last: it is not downstream of anything, so a healthy far end
	// with a broken near end must still be named.
	r = &Report{Target: "db:5432", Layers: []Layer{
		{Name: LayerL3, Status: OK},
		{Name: LayerL4, Status: OK},
		{Name: LayerSelf, Status: Broken},
	}}
	if c, _ := verdict(r); c != LayerSelf {
		t.Errorf("culprit = %q, want %q", c, LayerSelf)
	}
}

// "narc couldn't look" must never be reported as "everything is fine".
func TestVerdictAdmitsWhatItCouldNotCheck(t *testing.T) {
	r := &Report{Target: "db:5432", Layers: []Layer{
		{Name: LayerL3, Status: OK},
		{Name: LayerL4, Status: OK},
		{Name: LayerDep, Status: Skipped},
	}}
	culprit, sentence := verdict(r)
	if culprit != "" {
		t.Errorf("culprit = %q, want none", culprit)
	}
	if !strings.Contains(sentence, "could not check") {
		t.Errorf("verdict %q must admit the gap rather than claim health", sentence)
	}

	clean := &Report{Target: "db:5432", Layers: []Layer{
		{Name: LayerL3, Status: OK},
		{Name: LayerL4, Status: OK},
		{Name: LayerDep, Status: NA},
	}}
	if _, s := verdict(clean); !strings.Contains(s, "healthy") {
		t.Errorf("verdict = %q, want a clean bill", s)
	}
}

func TestExitCode(t *testing.T) {
	tests := []struct {
		name   string
		layers []Layer
		want   int
	}{
		{name: "healthy", layers: []Layer{{Status: OK}, {Status: NA}}, want: 0},
		{name: "skipped is not a failure", layers: []Layer{{Status: OK}, {Status: Skipped}}, want: 0},
		{name: "nobody knows whether it is reachable", layers: []Layer{{Name: LayerL3, Status: Skipped}, {Name: LayerL4, Status: Unreached}}, want: 69},
		{name: "not known, and broken", layers: []Layer{{Name: LayerL3, Status: Skipped}, {Name: LayerL4, Status: Broken}}, want: 2},
		{name: "degraded", layers: []Layer{{Status: OK}, {Status: Degraded}}, want: 1},
		{name: "broken", layers: []Layer{{Status: Degraded}, {Status: Broken}}, want: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &Report{Layers: tc.layers}
			if got := r.ExitCode(); got != tc.want {
				t.Errorf("ExitCode() = %d, want %d", got, tc.want)
			}
		})
	}
}

// A PMTU blackhole is the one failure a successful handshake cannot rule out:
// the three-way handshake and even a TCP reset travel in packets small enough
// to survive it, so every other signal reports health while the connection
// hangs. It must therefore override an otherwise-healthy L3, whatever produced
// that healthy verdict: as a warning while large pings are the only sign, because
// firewalls drop those too, and as the fault once TCP stalls as well (F143).
func TestVanishingLargePingsOverrideAHealthyL3(t *testing.T) {
	hole := path.MTU{Probed: true, Interface: 1500, Measured: 1284, Blackhole: true}

	tests := []struct {
		name string
		ev   evidence
	}{
		{
			name: "the handshake succeeded — small packets always do",
			ev:   evidence{icmpOK: true, icmpAvailable: true, tcpOpen: true, mtu: hole, mtuProbed: true},
		},
		{
			name: "ICMP is filtered but TCP connected",
			ev:   evidence{icmpAvailable: true, tcpOpen: true, mtu: hole, mtuProbed: true},
		},
		{
			name: "the port refused — that answer is small too",
			ev:   evidence{icmpOK: true, icmpAvailable: true, tcpRefused: true, mtu: hole, mtuProbed: true},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l3, _ := classify(tc.ev, 8080)
			if l3.Status != Degraded || !strings.Contains(l3.Verdict, "only large pings") {
				t.Fatalf("L3 = %v, want a warning with both causes (%s)", l3.Status, layerText(l3))
			}
			w := &walk{report: &Report{Layers: []Layer{l3}}}
			// F162: a service that never began to answer may be stuck.
			either := w.confirmBlackhole(tc.ev, arrived{largest: 536})
			if l := w.report.Layers[0]; !either || l.Status != Degraded || !strings.Contains(l.Verdict, "service is stuck") || !strings.Contains(l.Finding.Remedy, "TCPMSS") {
				t.Fatalf("want a warning with both causes: %+v", l)
			}
			// A larger packet that arrived disproves the path's part in the stall,
			// also beside a hole, which any lost packet leaves.
			other := &walk{report: &Report{Layers: []Layer{l3}}}
			if either := other.confirmBlackhole(tc.ev, arrived{hole: true, largest: 1448}); either || other.report.Layers[0].Status != OK || len(other.report.Layers[0].Extra) != 1 {
				t.Errorf("full-size segments arrive: %+v", other.report.Layers[0])
			}
			w.confirmBlackhole(tc.ev, arrived{hole: true, largest: 656})
			if l3 = w.report.Layers[0]; l3.Status != Broken {
				t.Fatalf("L3 = %v, want Broken (%s)", l3.Status, layerText(l3))
			}
			if l3.Finding == nil || !strings.Contains(l3.Finding.Title, "1284") {
				t.Errorf("L3 finding should name the measured size: %+v", l3.Finding)
			}
			if !strings.Contains(l3.Verdict, "MTU blackhole") {
				t.Errorf("verdict %q should name the blackhole", l3.Verdict)
			}
			if l3.Finding != nil && !strings.Contains(l3.Finding.Remedy, "TCPMSS") {
				t.Errorf("remedy should clamp MSS, got %q", l3.Finding.Remedy)
			}
		})
	}
}

// ...but it must never invent one. An unprobed or clean MTU leaves L3 alone,
// and a genuinely broken L3 keeps its own, more immediate verdict.
func TestClassifyDoesNotInventBlackholes(t *testing.T) {
	clean := path.MTU{Probed: true, Interface: 1500, Measured: 1500}

	l3, _ := classify(evidence{icmpOK: true, icmpAvailable: true, tcpOpen: true, mtu: clean, mtuProbed: true}, 443)
	if l3.Status != OK {
		t.Errorf("a clean MTU must leave L3 healthy, got %v (%s)", l3.Status, layerText(l3))
	}

	// Probe never ran: the zero value must not read as "measured 0, blackhole".
	l3, _ = classify(evidence{icmpOK: true, icmpAvailable: true, tcpOpen: true}, 443)
	if l3.Status != OK {
		t.Errorf("an unprobed MTU must leave L3 healthy, got %v (%s)", l3.Status, layerText(l3))
	}

	// Host unreachable *and* a stale blackhole reading: unreachable wins, since
	// the blackhole override only applies to an otherwise-healthy L3.
	hole := path.MTU{Probed: true, Interface: 1500, Measured: 1284, Blackhole: true}
	l3, l4 := classify(evidence{icmpAvailable: true, mtu: hole, mtuProbed: true}, 443)
	if l3.Status != Broken || strings.Contains(l3.Verdict, "blackhole") {
		t.Errorf("an unreachable host must keep its own verdict, got %s", layerText(l3))
	}
	if l4.Status != Unreached {
		t.Errorf("L4 = %v, want Unreached", l4.Status)
	}
}

// ---- TLS and APP verdicts ---------------------------------------------------

func tlsWalk(host string, isAddr bool) *walk {
	t := Target{Host: host, Port: 443, IsAddr: isAddr}
	return &walk{report: &Report{Target: t.String()}, target: t, port: t.Port}
}

func certReport(c hostdetail.Cert) *hostdetail.Report {
	c.Port = 443
	if c.NotAfter.IsZero() {
		c.NotAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	return &hostdetail.Report{Certs: []hostdetail.Cert{c}}
}

// "valid" used to mean only "not expired". Each way a certificate can be in
// date and still refused must now produce its own answer.
func TestProbeTLSJudgesTrustSeparatelyFromExpiry(t *testing.T) {
	cases := []struct {
		name   string
		cert   hostdetail.Cert
		isAddr bool
		want   Status
		says   string
	}{
		{"trusted", hostdetail.Cert{Subject: "a.test", Trust: hostdetail.TrustOK, SNI: true}, false, OK, "trusted, covers the name"},
		{"wrong name", hostdetail.Cert{Subject: "b.test", SANs: []string{"b.test"}, Trust: hostdetail.TrustNameMismatch, SNI: true}, false, Broken, "is for b.test, not a.test"},
		{"issuer unknown here", hostdetail.Cert{Subject: "a.test", Issuer: "Corp CA", Trust: hostdetail.TrustUnknownAuthority, ChainLen: 2, SNI: true}, false, Degraded, "does not trust the issuer"},
		{"leaf only", hostdetail.Cert{Subject: "a.test", Issuer: "R11", Trust: hostdetail.TrustUnknownAuthority, ChainLen: 1, SNI: true}, false, Degraded, "sent only its own certificate"},
		{"self-signed", hostdetail.Cert{Subject: "a.test", Trust: hostdetail.TrustSelfSigned, SelfSigned: true, SNI: true}, false, OK, "self-signed"},
		{"expired", hostdetail.Cert{Subject: "a.test", NotAfter: time.Now().Add(-48 * time.Hour), Trust: hostdetail.TrustExpired, SNI: true}, false, Broken, "expired"},
		// By address the server was never told which site was wanted, so a
		// certificate for some other name is the expected answer, not a fault.
		{"by address, default cert", hostdetail.Cert{Subject: "b.test", Trust: hostdetail.TrustNameMismatch}, true, OK, "default certificate"},
		{"unverified blind read", hostdetail.Cert{Subject: "a.test"}, false, OK, "not verified"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := "a.test"
			if tc.isAddr {
				host = "10.0.0.5"
			}
			l := tlsWalk(host, tc.isAddr).probeTLS(certReport(tc.cert))
			if l.Status != tc.want {
				t.Errorf("status = %s, want %s (%s)", l.Status, tc.want, layerText(l))
			}
			if !strings.Contains(layerText(l), tc.says) {
				t.Errorf("missing %q in: %s", tc.says, layerText(l))
			}
			if (l.Status == Broken || l.Status == Degraded) && (l.Finding == nil || l.Finding.Remedy == "") {
				t.Error("a broken or degraded TLS layer must carry a remedy")
			}
			// The word that started this: never "trusted" unless it was verified.
			if tc.cert.Trust != hostdetail.TrustOK && strings.Contains(l.Detail, "trusted,") {
				t.Errorf("claims trust it did not establish: %s", l.Detail)
			}
		})
	}
}

func TestProbeAppReadsTheStatusLine(t *testing.T) {
	svc := func(status int, banner, source string) *hostdetail.Report {
		return &hostdetail.Report{Services: []hostdetail.Service{{
			Port: 443, State: "open", Name: "https", Product: "nginx", HTTPStatus: status, Banner: banner, Source: source,
		}}}
	}
	cases := []struct {
		name string
		rep  *hostdetail.Report
		want Status
	}{
		{"200", svc(200, "HTTP/1.1 200 OK", "native"), OK},
		{"404 is the app answering", svc(404, "HTTP/1.1 404 Not Found", "native"), OK},
		{"500", svc(500, "HTTP/1.1 500 Internal Server Error", "native"), Degraded},
		{"502", svc(502, "HTTP/1.1 502 Bad Gateway", "native"), Broken},
		{"503", svc(503, "HTTP/1.1 503 Service Unavailable", "native"), Broken},
		{"504", svc(504, "HTTP/1.1 504 Gateway Timeout", "native"), Broken},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := tlsWalk("a.test", false).probeApp(tc.rep)
			if l.Status != tc.want {
				t.Errorf("status = %s, want %s", l.Status, tc.want)
			}
			if l.Status == Broken && (l.Finding == nil || l.Finding.Remedy == "" || l.Verdict == "") {
				t.Error("a broken APP layer needs a remedy and a verdict sentence")
			}
		})
	}

	// A name that came only from the port table must be labelled as a guess.
	guess := &hostdetail.Report{Services: []hostdetail.Service{{Port: 445, State: "open", Name: "microsoft-ds", Source: "port"}}}
	if l := tlsWalk("a.test", false).probeApp(guess); !strings.Contains(l.Detail, "named from the port number") {
		t.Errorf("a port-table guess read as an observation: %s", l.Detail)
	}
}

// SELF must not count sockets nobody holds — narc's own last run leaves exactly
// those — and must keep counting what a process does hold, CLOSE_WAIT above all.
func TestOrphanedClosing(t *testing.T) {
	cases := []struct {
		state string
		pid   int
		want  bool
	}{
		{"TIME_WAIT", 0, true},
		{"FIN_WAIT1", 0, true},
		{"LAST_ACK", 0, true},
		{"FIN_WAIT2", 4021, false}, // half-closed, still held: real behaviour
		{"CLOSE_WAIT", 0, false},   // the leak SELF exists to find
		{"CLOSE_WAIT", 4021, false},
		{"ESTABLISHED", 0, false}, // another user's socket, pid unknown
		{"SYN_SENT", 0, false},
	}
	for _, c := range cases {
		if got := orphanedClosing(conns.Socket{State: c.state, PID: c.pid}); got != c.want {
			t.Errorf("%s pid %d: got %v, want %v", c.state, c.pid, got, c.want)
		}
	}
}

// WHY-02: a watch speaks when the answer changes, not when a number does.
func TestAnswerIgnoresMeasurements(t *testing.T) {
	mk := func(l4 Status, detail string) *Report {
		r := &Report{Layers: []Layer{
			{Name: LayerDNS, Status: OK, Detail: "1 address"},
			{Name: LayerL4, Status: l4, Detail: detail},
		}}
		if l4 == Broken {
			r.Culprit = LayerL4
		}
		return r
	}
	a, b := mk(OK, "open, 200µs handshake"), mk(OK, "open, 9ms handshake")
	if a.Answer() != b.Answer() {
		t.Errorf("a different latency changed the answer: %q vs %q", a.Answer(), b.Answer())
	}
	c := mk(Broken, "refused")
	if a.Answer() == c.Answer() {
		t.Error("a broken layer did not change the answer")
	}
	d := mk(Degraded, "slow")
	if a.Answer() == d.Answer() || d.Summary() != "degraded at L4" {
		t.Errorf("degraded: answer %q summary %q", d.Answer(), d.Summary())
	}
	if a.Summary() != "healthy" || c.Summary() != "broken at L4" {
		t.Errorf("summaries %q %q", a.Summary(), c.Summary())
	}
}

// F57: a TLS handshake that ran out of time is "not checked", not "not TLS" —
// that was a healthy verdict for a slow server's expired certificate. A
// plain-text service narc recognises keeps its "not TLS".
func TestTLSUnread(t *testing.T) {
	timedOut := func(port int, svc string) *hostdetail.Report {
		return &hostdetail.Report{TLSTimedOut: []int{port},
			Services: []hostdetail.Service{{Port: port, Name: svc, State: "open"}}}
	}
	for _, tc := range []struct {
		name string
		det  *hostdetail.Report
		port int
		want bool
	}{
		{"443, slow", timedOut(443, "http"), 443, true},
		{"unknown service, slow", timedOut(18443, "unknown"), 18443, true},
		{"modbus waits for the client", timedOut(502, "modbus"), 502, false},
		{"answered with a cert", &hostdetail.Report{TLSTimedOut: []int{443}, Certs: []hostdetail.Cert{{Port: 443}}}, 443, false},
		{"refused TLS outright", &hostdetail.Report{}, 443, false},
	} {
		if got := tlsUnread(tc.det, tc.port); got != tc.want {
			t.Errorf("%s: tlsUnread = %v, want %v", tc.name, got, tc.want)
		}
	}
	for d, want := range map[time.Duration]time.Duration{
		100 * time.Millisecond:  2 * time.Second,
		1200 * time.Millisecond: 4800 * time.Millisecond,
		5 * time.Second:         8 * time.Second,
	} {
		if got := serviceBudget(d); got != want {
			t.Errorf("serviceBudget(%v) = %v, want %v", d, got, want)
		}
	}
}

// F58: "localhost:8080" with the service bound to 127.0.0.1 — ::1 refuses,
// 127.0.0.1 accepts, and every client here connects. The walk takes the open
// family and says why; it used to stop at "nothing is listening".
func TestRefusedFamilyNote(t *testing.T) {
	w := &walk{
		report: &Report{Addresses: []string{"::1", "127.0.0.1"}, Layers: []Layer{
			{Name: LayerDNS, Status: OK, Detail: "::1 (1 IPv6 · 1 IPv4)"},
			{Name: LayerL4, Status: OK, Detail: "open, 100µs handshake"},
		}},
		target: Target{Host: "localhost", Port: 8080},
	}
	w.refusedFamilyNote("::1", "127.0.0.1")
	if d := w.report.layer(LayerDNS).Detail; !strings.HasPrefix(d, "127.0.0.1") {
		t.Errorf("DNS row names %q, want the address walked first", d)
	}
	want := "IPv4 only: [::1]:8080 refused it, and clients move on to IPv4 at once"
	if d := w.report.layer(LayerL4).Detail; !strings.Contains(d, want) {
		t.Errorf("L4 = %q, want %q in it", d, want)
	}
}

// A website typed without a port (F45): 443 when it is open, else 80, and
// nothing else — a portless walk must not pick an arbitrary service to speak
// for.
func TestWebPort(t *testing.T) {
	cases := []struct {
		open []int
		want int
	}{
		{[]int{80, 443}, 443},
		{[]int{22, 443, 8080}, 443},
		{[]int{80}, 80},
		{[]int{22, 80, 8080}, 80},
		{[]int{22, 5432, 8080}, 0},
		{nil, 0},
	}
	for _, tc := range cases {
		if got := webPort(tc.open); got != tc.want {
			t.Errorf("webPort(%v) = %d, want %d", tc.open, got, tc.want)
		}
	}
}

// "not TLS" would be an answer to a question narc did not ask.
func TestTLSRowSaysAnIndustrialPortWasNotAsked(t *testing.T) {
	w := &walk{report: &Report{}, target: Target{Host: "192.0.2.1", IsAddr: true}, port: 44818}
	if l := w.probeTLS(&hostdetail.Report{}); l.Status != NA || !strings.Contains(l.Detail, "not asked") {
		t.Errorf("got %+v", l)
	}
}

// F117: silence from a probe that --timeout cut off was "the network", exit 2.
func TestSilenceAfterTheTimeRanOutIsNoVerdict(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ev     evidence
		l3, l4 Status
	}{
		{"nothing yet", evidence{icmpAvailable: true, cut: true}, Skipped, Skipped},
		{"ping answered", evidence{icmpAvailable: true, icmpOK: true, cut: true}, OK, Skipped},
		{"no port named, nothing yet", evidence{icmpAvailable: true, portScanned: true, cut: true}, Skipped, Unreached},
		{"no port named, ping answered", evidence{icmpAvailable: true, icmpOK: true, portScanned: true, cut: true}, OK, Skipped},
	} {
		l3, l4 := classify(tc.ev, 443)
		if l3.Status != tc.l3 || l4.Status != tc.l4 {
			t.Errorf("%s: L3 %v, L4 %v", tc.name, l3.Status, l4.Status)
		}
	}
}

func TestAWalkWithoutTimeDecidesNothing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // accepts, and never says a word
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	o := DefaultOptions()
	o.NoSelf, o.NoPath = true, true
	for _, timeout := range []time.Duration{time.Nanosecond, 1700 * time.Millisecond} {
		o.Timeout = timeout
		r := Run(context.Background(), Target{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, IsAddr: true}, o)
		if r.ExitCode() != 69 || r.Culprit != "" || !strings.Contains(r.Verdict, "--timeout") {
			t.Errorf("%s: exit %d, culprit %q, %q", timeout, r.ExitCode(), r.Culprit, r.Verdict)
		}
	}
}

// F130: with a dead first DNS server and a working second, every program here
// gets its answer after 5 s, and why said that the name does not exist.
func TestLookups(t *testing.T) {
	if LookupTime < 6*time.Second {
		t.Errorf("%s ends before the system asks the second DNS server", LookupTime)
	}
	if l := resolved("db.example", "192.0.2.1", 5*time.Second); l.Status != Degraded || !strings.Contains(layerText(l), "5s") {
		t.Errorf("slow: %+v", l)
	}
	if l := resolved("db.example", "192.0.2.1", 90*time.Millisecond); l.Status != OK || l.Detail != "192.0.2.1" {
		t.Errorf("quick: %+v", l)
	}
	for _, tc := range []struct {
		err        error
		want, wont string
	}{
		{&net.DNSError{Err: "no such host", IsNotFound: true}, "does not resolve", "answered"},
		{&net.DNSError{Err: "i/o timeout", IsTimeout: true}, "no DNS server answered", "does not resolve"},
		{nil, "does not resolve", "answered"},
		// F168: a server that is not there, or fails, says nothing about the name.
		{&net.DNSError{Err: "read udp 127.0.0.1:53: connection refused"}, "could not be asked", "does not resolve"},
		{&net.DNSError{Err: "server misbehaving", IsTemporary: true}, "failed to look up", "does not resolve"},
	} {
		if l := noAddress("db.example", tc.err); l.Status != Broken || !strings.Contains(layerText(l), tc.want) || strings.Contains(layerText(l), tc.wont) {
			t.Errorf("%v: %s", tc.err, layerText(l))
		}
	}
}

// F156: beside a leak, "the far end is healthy" was said without a look at it.
func TestTheFarEndIsHealthyOnlyWhenItWasSeenToBe(t *testing.T) {
	for app, healthy := range map[Status]bool{OK: true, Skipped: false, Degraded: false, NA: false} {
		r := &Report{Target: "db:5432", Layers: []Layer{
			{Name: LayerL4, Status: OK}, {Name: LayerApp, Status: app}, {Name: LayerSelf, Status: Broken, Verdict: "this host leaks.", ownFault: true},
		}}
		c, s := verdict(r)
		if c != LayerSelf || strings.Contains(s, "far end is healthy") != healthy || !strings.Contains(s, "this host leaks.") {
			t.Errorf("APP %v: %s: %s", app, c, s)
		}
	}
}

// F163: a slow resolver of our own is not "at the far end", and SYNs without an
// answer say nothing good about it.
func TestWhatIsSaidOfTheFarEnd(t *testing.T) {
	r := &Report{Target: "db", Layers: []Layer{{Name: LayerDNS, Status: Degraded}, {Name: LayerApp, Status: OK}, {Name: LayerSelf, Status: Broken, Verdict: "leak.", ownFault: true}}}
	if _, s := verdict(r); strings.Contains(s, "DNS") {
		t.Errorf("got %q", s)
	}
	r.Layers[2] = Layer{Name: LayerSelf, Status: Broken, Verdict: "no answer."}
	if _, s := verdict(r); s != "no answer." {
		t.Errorf("got %q", s)
	}
}
