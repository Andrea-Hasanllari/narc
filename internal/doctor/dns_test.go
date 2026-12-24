package doctor

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// server answers every question with code, after ignoring the first few.
func server(t *testing.T, code dnsmessage.RCode, ignore int) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil {
				continue
			}
			if ignore > 0 {
				ignore--
				continue
			}
			m.Response, m.RCode = true, code
			m.ID++ // somebody else's answer comes first, and must not count
			wrong, _ := m.Pack()
			m.ID--
			right, _ := m.Pack()
			_, _ = pc.WriteTo(wrong, from)
			_, _ = pc.WriteTo(right, from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestAskResolver(t *testing.T) {
	closed, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	for _, tc := range []struct {
		name, server string
		want         dnsReply
	}{
		{"works", server(t, dnsmessage.RCodeNameError, 0), dnsReply{answered: true, code: dnsmessage.RCodeNameError}},
		{"one packet lost", server(t, dnsmessage.RCodeNameError, 1), dnsReply{answered: true, code: dnsmessage.RCodeNameError}},
		{"no upstream", server(t, dnsmessage.RCodeServerFailure, 0), dnsReply{answered: true, code: dnsmessage.RCodeServerFailure}},
		{"silent", server(t, 0, 99), dnsReply{}},
		{"nothing there", closed.LocalAddr().String(), dnsReply{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := askResolver(context.Background(), tc.server); got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if got := askResolver(ctx, server(t, 0, 99)); !got.cut {
		t.Errorf("cut off by doctor's own time: %+v", got)
	}
}

// F121: a resolver that answered SERVFAIL was "not answering", CRITICAL.
func TestJudgeDNS(t *testing.T) {
	works := dnsReply{answered: true, code: dnsmessage.RCodeNameError}
	fails := dnsReply{answered: true, code: dnsmessage.RCodeServerFailure}
	refuses := dnsReply{answered: true, code: dnsmessage.RCodeRefused}
	for _, tc := range []struct {
		name string
		said []dnsReply
		exit int
		want string
	}{
		{"all work", []dnsReply{works, works}, 0, "2 DNS resolvers answering"},
		{"all dead", []dnsReply{{}, {}}, 2, "no configured DNS resolver"},
		{"one dead", []dnsReply{works, {}}, 1, "1 of 2"},
		{"no upstream", []dnsReply{fails}, 1, "SERVFAIL"},
		{"refuses this host", []dnsReply{works, refuses}, 1, "REFUSED"},
		{"one dead, one fails", []dnsReply{{}, fails}, 1, "SERVFAIL"},
		{"no time left", []dnsReply{{cut: true}}, 0, "time ran out"},
	} {
		r := &Report{Resolvers: []string{"192.0.2.53", "192.0.2.54"}[:len(tc.said)]}
		judgeDNS(r, tc.said)
		text := strings.Join(append(r.OK, r.Skipped...), " ")
		for _, f := range r.Findings {
			text += " " + f.Title
		}
		if r.ExitCode() != tc.exit || !strings.Contains(text, tc.want) {
			t.Errorf("%s: exit %d, %q", tc.name, r.ExitCode(), text)
		}
		if tc.name == "no upstream" && strings.Contains(text, "not answering") {
			t.Errorf("a resolver that answered is %q", text)
		}
	}
}

// F149: the test question is about a name that does not exist, and a resolver
// whose upstream is dead can answer that one.
func TestARealNameThatIsNotFoundIsAWarningOnlyWhenOnline(t *testing.T) {
	timeout := &net.DNSError{Err: "i/o timeout", Name: "portal.example", IsTimeout: true}
	notFound := &net.DNSError{Err: "server misbehaving", Name: "portal.example"}
	for _, tc := range []struct {
		name           string
		r              *Report
		found, skipped int
	}{
		{"found", &Report{online: true}, 0, 0},
		{"not found, online", &Report{online: true, noLookup: notFound}, 1, 0},
		{"the DNS servers are dead, which is a finding of its own", &Report{online: true, dnsReported: true, noLookup: notFound}, 0, 1},
		{"no answer in time", &Report{online: true, noLookup: timeout}, 1, 0},
		{"no answer in time, and a dead server is reported", &Report{online: true, deadResolver: true, noLookup: timeout}, 0, 1},
		{"not found, offline", &Report{noLookup: notFound}, 0, 1},
	} {
		judgeLookup(tc.r)
		if len(tc.r.Findings) != tc.found || len(tc.r.Skipped) != tc.skipped {
			t.Errorf("%s: findings %v, skipped %v", tc.name, tc.r.Findings, tc.r.Skipped)
		}
	}
}

// Only a finding about the servers may stand in for the one about the name. No
// server listed, or none that narc had the time to ask, is not one, and doctor
// said "nothing wrong found" where no name resolves.
func TestOnlyADNSFindingSilencesTheNextOne(t *testing.T) {
	for name, tc := range map[string]struct {
		said []dnsReply
		want bool
	}{
		"dead":             {[]dnsReply{{}}, true},
		"cut off":          {[]dnsReply{{cut: true}}, false},
		"none configured":  {nil, false},
		"one works of two": {[]dnsReply{{answered: true}, {}}, false},
	} {
		r := &Report{Resolvers: make([]string, len(tc.said))}
		if tc.said == nil {
			checkDNS(t.Context(), r, Options{})
		} else {
			judgeDNS(r, tc.said)
		}
		if r.dnsReported != tc.want {
			t.Errorf("%s: %v", name, r.dnsReported)
		}
	}
}

// F149: what one check learns has to reach the one that judges it.
func TestAFailedLookupReachesItsVerdict(t *testing.T) {
	notFound := &net.DNSError{Err: "server misbehaving", Name: "portal.example"}
	dns := &Report{}
	dns.portalAnswer(&webProbe{err: notFound}, true)
	up := &Report{}
	up.reportUpstream(upstreamFacts{gate: gateUp, v4: reach{tried: true, ok: true}})
	r := &Report{}
	r.merge(dns)
	r.merge(up)
	judgeLookup(r)
	found := false
	for _, f := range r.Findings {
		found = found || strings.Contains(f.Title, "can't be looked up")
	}
	if !found {
		t.Errorf("got %+v", r.Findings)
	}
	slow := &Report{}
	if slow.portalAnswer(&webProbe{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}, true); slow.noLookup == nil {
		t.Error("a resolver that is silent for real names was only a skipped line")
	}
	r = &Report{}
	if r.merge(&Report{dnsReported: true, deadResolver: true}); !r.dnsReported || !r.deadResolver {
		t.Error("what the DNS check found is lost on the way to judgeLookup")
	}
	unable := &Report{}
	if unable.portalAnswer(&webProbe{err: notFound}, false); unable.noLookup != nil {
		t.Error("narc could not ask, which says nothing about the name")
	}
}

// F151: an ARP answer from before the ping is no sign of life now.
func TestAnOldARPAnswerIsNoGateway(t *testing.T) {
	for age, want := range map[time.Duration]gateState{time.Second: gateNoPing, 20 * time.Second: gateOldARP, time.Minute: gateSilent} {
		if got := silentGate(2500*time.Millisecond, func(within time.Duration) bool { return age <= within }); got != want {
			t.Errorf("answered %s ago: %v, want %v", age, got, want)
		}
	}
}

// The transport reported its own deadline, so a lookup that hung was no DNS
// error, and doctor said "nothing wrong found" where no real name resolves.
func TestALookupThatHangsIsADNSError(t *testing.T) {
	mute, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mute.Close()
	names := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", mute.LocalAddr().String())
	}}
	p := fetchProbe(t.Context(), "http://portal.example/", names)
	var dns *net.DNSError
	if !errors.As(p.err, &dns) || !dns.IsTimeout {
		t.Errorf("got %#v", p.err)
	}
}
