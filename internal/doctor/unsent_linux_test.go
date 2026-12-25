package doctor

import (
	"context"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/Andrea-Hasanllari/narc/internal/platform"
)

// F135: with no free file descriptor, "could not ask" was "does not answer",
// and that is CRITICAL.
func TestNoFreeFilesIsNoVerdictOnTheNetwork(t *testing.T) {
	// Asked while there are files left. Where the system allows no ping, as on
	// GitHub's runners, that is the reason narc gives.
	reason := "this machine could not ask it"
	if !platform.ICMPAvailable() {
		reason = "narc can't send ICMP here"
	}
	var was syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &was); err != nil {
		t.Fatal(err)
	}
	low := was
	low.Cur = 64
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &was) }()
	for {
		f, err := os.Open(os.DevNull)
		if err != nil {
			break
		}
		defer f.Close()
	}

	r := &Report{Resolvers: []string{"127.0.0.1"}}
	said := askResolver(context.Background(), net.JoinHostPort(r.Resolvers[0], "53"))
	judgeDNS(r, []dnsReply{said})
	if len(r.Findings) != 0 || len(r.Skipped) != 1 {
		t.Errorf("dns: findings %v, skipped %v", r.Findings, r.Skipped)
	}

	up := probeUpstream(context.Background(), []string{"127.0.0.1"})
	if up.unsent == nil {
		t.Fatalf("upstream: %+v", up)
	}
	for _, gate := range []gateState{gateUp, gateSilent, gateUnknown, gateNo4} {
		f := upstreamFacts{gateway: "192.0.2.1", iface: "eth0", gate: gate, v4: up, v6: up, gateErr: up.unsent}
		findings, _, skips := judgeUpstream(f)
		for _, got := range findings {
			if got.Severity != Info {
				t.Errorf("gate %d: %v", gate, got)
			}
		}
		if len(skips) == 0 {
			t.Errorf("gate %d: nothing says what was not checked", gate)
		}
	}

	// The whole check, not only its parts: a ping that was not sent is no dead gateway.
	r = &Report{Iface: "lo", Gateway: "192.0.2.1"}
	checkGateway(t.Context(), r, Options{})
	if s := strings.Join(r.Skipped, "; "); !strings.Contains(s, "gateway 192.0.2.1: "+reason) {
		t.Errorf("the gateway's own line is missing: %s", s)
	}
	for _, f := range r.Findings {
		if f.Severity == Critical {
			t.Errorf("got %+v", f)
		}
	}
}
