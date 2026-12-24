package doctor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/nic"
)

func fixtureProc(t *testing.T, files map[string]string) {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
}

// Real header/value pairs from a Linux 7.3 host, MaxConn's -1 included.
const snmpFixture = `Ip: Forwarding DefaultTTL InReceives
Ip: 1 64 98765
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors
Tcp: 1 200 120000 -1 533 86 27 45 16 52249 52328 138 0 271 0
Udp: InDatagrams NoPorts
Udp: 10 2
`

const netstatFixture = `TcpExt: SyncookiesSent ListenOverflows ListenDrops TCPFastOpenListenOverflow
TcpExt: 0 340 345 0
IpExt: InNoRoutes
IpExt: 0
`

func TestReadTCPCounters(t *testing.T) {
	fixtureProc(t, map[string]string{"net/snmp": snmpFixture, "net/netstat": netstatFixture})
	c, err := readTCPCounters()
	if err != nil {
		t.Fatal(err)
	}
	want := tcpCounters{outSegs: 52328, retransSegs: 138, listenOverflows: 340, listenDrops: 345}
	if c != want {
		t.Errorf("got %+v, want %+v", c, want)
	}
}

func run(f func(*Report)) *Report {
	r := &Report{Findings: []Finding{}}
	f(r)
	return r
}

func TestJudgeRetransmits(t *testing.T) {
	tests := []struct {
		name    string
		out, re uint64
		sev     Severity
		finding bool
		ok      string
	}{
		// The staged 15% netem link: TCP backed off to ~200 segments a second.
		// A volume floor alone hid this; evidence-based it is critical.
		{"lossy path sends little", 209, 40, Critical, true, ""},
		{"3% over a busy second", 943, 23, Warning, true, ""},
		{"clean", 944, 0, Info, false, "TCP retransmits 0.0%"},
		{"idle host", 30, 0, Info, false, "too little TCP traffic"},
		// Two resends in sixty segments is 3%, and still not evidence.
		{"one unlucky burst", 60, 2, Info, false, "too little TCP traffic"},
		{"low rate, low count is clean", 900, 3, Info, false, "TCP retransmits 0.3%"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := run(func(r *Report) {
				judgeRetransmits(r, tcpCounters{outSegs: 1000, retransSegs: 10},
					tcpCounters{outSegs: 1000 + tc.out, retransSegs: 10 + tc.re})
			})
			if tc.finding {
				if len(r.Findings) != 1 || r.Findings[0].Severity != tc.sev {
					t.Fatalf("findings = %+v", r.Findings)
				}
				return
			}
			if len(r.Findings) != 0 || len(r.OK) != 1 || !strings.Contains(r.OK[0], tc.ok) {
				t.Errorf("findings %+v, ok %q", r.Findings, r.OK)
			}
		})
	}
}

// A counter that went backwards was reset (or is from another namespace's
// read): it is not a negative number of drops, and certainly not a huge one.
func TestCounterResetIsNotAnOverflow(t *testing.T) {
	r := run(func(r *Report) {
		judgeListenQueue(context.Background(), r,
			tcpCounters{listenOverflows: 900, listenDrops: 900},
			tcpCounters{listenOverflows: 3, listenDrops: 3})
	})
	if len(r.Findings) != 0 {
		t.Errorf("a reset counter became %+v", r.Findings)
	}
}

func TestListenOverflowIsReported(t *testing.T) {
	r := run(func(r *Report) {
		judgeListenQueue(context.Background(), r,
			tcpCounters{listenOverflows: 190, listenDrops: 195},
			tcpCounters{listenOverflows: 340, listenDrops: 345})
	})
	if len(r.Findings) != 1 || r.Findings[0].Severity != Warning ||
		!strings.Contains(r.Findings[0].Title, "150") || r.Findings[0].Remedy == "" {
		t.Errorf("got %+v", r.Findings)
	}
}

func TestConntrack(t *testing.T) {
	cases := []struct {
		count, max string
		sev        Severity
		finding    bool
	}{
		{"1000", "65536", Info, false},
		{"55000", "65536", Warning, true},
		{"65000", "65536", Warning, true}, // nothing is dropped yet
		{"65536", "65536", Critical, true},
	}
	for _, c := range cases {
		fixtureProc(t, map[string]string{
			"sys/net/netfilter/nf_conntrack_count": c.count + "\n",
			"sys/net/netfilter/nf_conntrack_max":   c.max + "\n",
		})
		r := run(func(r *Report) { checkConntrack(context.Background(), r, Options{}) })
		if c.finding {
			if len(r.Findings) != 1 || r.Findings[0].Severity != c.sev ||
				!strings.Contains(r.Findings[0].Remedy, "nf_conntrack_max=131072") {
				t.Errorf("%s/%s: %+v", c.count, c.max, r.Findings)
			}
			if strings.Contains(r.Findings[0].Remedy, "%%") {
				t.Errorf("unformatted %%%% in remedy: %q", r.Findings[0].Remedy)
			}
		} else if len(r.Findings) != 0 || len(r.OK) != 1 {
			t.Errorf("%s/%s: findings %+v ok %v", c.count, c.max, r.Findings, r.OK)
		}
	}
	// Not loaded: nothing can fill up, and saying "skipped" would be noise.
	fixtureProc(t, map[string]string{})
	r := run(func(r *Report) { checkConntrack(context.Background(), r, Options{}) })
	if len(r.Findings)+len(r.OK)+len(r.Skipped) != 0 {
		t.Errorf("no conntrack: %+v", r)
	}
}

func TestJudgeUpstream(t *testing.T) {
	up := reach{tried: true, ok: true, via: "1.1.1.1", rtt: 5 * time.Millisecond}
	down := reach{tried: true}
	v6up := reach{tried: true, ok: true, via: "2606:4700:4700::1111", rtt: 6 * time.Millisecond}
	base := upstreamFacts{gateway: "192.168.1.1", gateRTT: time.Millisecond, iface: "wlan0"}

	tests := []struct {
		name   string
		mut    func(*upstreamFacts)
		titles []string // substrings, one per expected finding, in order
		sev    []Severity
		ok     string
	}{
		{"all well", func(f *upstreamFacts) { f.gate, f.v4, f.v6 = gateUp, up, v6up }, nil, nil, "IPv6 works"},
		{"no IPv6 route is not a fault", func(f *upstreamFacts) { f.gate, f.v4 = gateUp, up }, nil, nil, "internet reachable over IPv4"},
		{"uplink down", func(f *upstreamFacts) { f.gate, f.v4 = gateUp, down },
			[]string{"the LAN is fine, the uplink is not"}, []Severity{Warning}, ""},
		{"uplink down behind a proxy is by design", func(f *upstreamFacts) { f.gate, f.v4, f.proxy = gateUp, down, "HTTPS_PROXY" },
			[]string{"the LAN is fine"}, []Severity{Info}, ""},
		{"IPv6 routed and broken", func(f *upstreamFacts) { f.gate, f.v4, f.v6 = gateUp, up, down },
			[]string{"IPv6 is routed here and broken"}, []Severity{Warning}, ""},
		// The false CRITICAL this check removes.
		{"gateway ignores ping, traffic flows", func(f *upstreamFacts) { f.gate, f.v4 = gateSilent, up }, nil, nil, "ignores ping"},
		{"gateway down and nothing beyond", func(f *upstreamFacts) { f.gate, f.v4 = gateSilent, down },
			[]string{"is not answering ICMP"}, []Severity{Critical}, ""},
		{"gateway ignores ping but answers ARP, nothing beyond", func(f *upstreamFacts) { f.gate, f.v4 = gateNoPing, down },
			[]string{"nothing beyond the gateway answers"}, []Severity{Warning}, "answers ARP"},
		// F151: an answer from before the ping vouched for a dead gateway.
		{"gateway silent, its ARP answer is old", func(f *upstreamFacts) { f.gate, f.v4 = gateOldARP, down },
			[]string{"itself may be gone"}, []Severity{Warning}, ""},
		{"gateway silent, its ARP answer is old, traffic flows", func(f *upstreamFacts) { f.gate, f.v4 = gateOldARP, up }, nil, nil, "traffic flows"},
		{"the same behind a proxy", func(f *upstreamFacts) { f.gate, f.v4, f.proxy = gateNoPing, down, "HTTPS_PROXY" },
			[]string{"nothing beyond the gateway answers"}, []Severity{Info}, "answers ARP"},
		// IPv6 leaves through another router: it does not vouch for this one.
		{"IPv4 down, IPv6 up", func(f *upstreamFacts) { f.gate, f.v4, f.v6 = gateSilent, down, v6up },
			[]string{"IPv4 is down at the gateway"}, []Severity{Warning}, ""},
		{"IPv4 uplink down, IPv6 up", func(f *upstreamFacts) { f.gate, f.v4, f.v6 = gateUp, down, v6up },
			[]string{"only IPv6 gets out"}, []Severity{Warning}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := base
			tc.mut(&f)
			findings, oks, _ := judgeUpstream(f)
			if len(findings) != len(tc.titles) {
				t.Fatalf("findings = %+v, want %d", findings, len(tc.titles))
			}
			for i, want := range tc.titles {
				if !strings.Contains(findings[i].Title, want) || findings[i].Severity != tc.sev[i] || findings[i].Remedy == "" {
					t.Errorf("finding %d = %+v, want %q at %v", i, findings[i], want, tc.sev[i])
				}
			}
			if tc.ok != "" && !strings.Contains(strings.Join(oks, " | "), tc.ok) {
				t.Errorf("oks = %q, want %q", oks, tc.ok)
			}
		})
	}
}

// F127: one sample can't show a change, and the line still said "no errors".
func TestOneSampleIsNoCleanLink(t *testing.T) {
	links := []nic.Link{{Name: "eth0"}}
	r := run(func(r *Report) {
		judgeLinks(r, &nic.Report{Links: links, Skipped: []string{"only one sample"}})
	})
	if len(r.OK) != 0 || len(r.Skipped) != 1 {
		t.Errorf("one sample: ok %q, skipped %q", r.OK, r.Skipped)
	}
	r = run(func(r *Report) { judgeLinks(r, &nic.Report{Links: links, Deltas: []nic.Delta{{Name: "eth0"}}}) })
	if len(r.OK) != 1 || len(r.Skipped) != 0 {
		t.Errorf("two samples: ok %q, skipped %q", r.OK, r.Skipped)
	}
}
