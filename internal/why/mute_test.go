package why

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/hostdetail"
)

// F145: the kernel accepts for a process that never does, and that was healthy.
func TestAServiceThatNeverAnswersIsNotHealthy(t *testing.T) {
	silent := func(port int) *hostdetail.Report {
		return &hostdetail.Report{Services: []hostdetail.Service{{Port: port, State: "open", Name: "unknown", Source: "port"}}}
	}
	for port, want := range map[int]Status{8080: Degraded, 5432: Degraded, 7777: Skipped, 502: Skipped} {
		w := &walk{report: &Report{}, port: port}
		if l := w.probeApp(silent(port)); l.Status != want {
			t.Errorf("port %d: %s, want %s", port, l.Status, want)
		}
	}
	w := &walk{report: &Report{}, port: 443}
	if l := w.probeTLS(&hostdetail.Report{TLSTimedOut: []int{443}}); l.Status != Degraded || l.Finding == nil {
		t.Errorf("a TLS port that never answers: %s", l.Status)
	}
}

// F146: --timeout ended the GET, and the walk ended as healthy.
func TestOutOfTimeDuringTheRequestIsNotHealthy(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			<-stop
		}
	}))
	defer srv.Close()
	defer close(stop)
	r := Run(context.Background(), Target{Host: "127.0.0.1", Port: srv.Listener.Addr().(*net.TCPAddr).Port, IsAddr: true},
		Options{NoSelf: true, NoPath: true, Timeout: 2500 * time.Millisecond})
	if r.ExitCode() != exitUnknown {
		t.Errorf("exit %d: %s", r.ExitCode(), r.Verdict)
	}
}
