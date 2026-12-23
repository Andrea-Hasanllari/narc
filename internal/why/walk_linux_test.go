package why

import (
	"context"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// useUpFiles leaves this process without a free file descriptor until the test
// ends.
func useUpFiles(t *testing.T) {
	t.Helper()
	var was syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &was); err != nil {
		t.Fatal(err)
	}
	low := was
	low.Cur = 64
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	var held []*os.File
	t.Cleanup(func() {
		for _, f := range held {
			f.Close()
		}
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &was)
	})
	for {
		f, err := os.Open(os.DevNull)
		if err != nil {
			return
		}
		held = append(held, f)
	}
}

// F135: "could not ask" was "does not answer", exit 2.
func TestNoFreeFilesIsNoVerdictOnTheTarget(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	useUpFiles(t)
	for _, target := range []Target{
		{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, IsAddr: true},
		{Host: "127.0.0.1", IsAddr: true},
		{Host: "db.example", Port: 5432},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		r := Run(ctx, target, Options{NoSelf: true, NoPath: true})
		cancel()
		if r.ExitCode() != exitUnknown || r.Culprit != "" {
			t.Errorf("%s:%d: exit %d, culprit %q: %s", target.Host, target.Port, r.ExitCode(), r.Culprit, r.Verdict)
		}
	}
}

// F138: SELF went on waiting for an address after the walk had failed.
func TestAFailureInsideTheDNSStepEndsTheWalkAtOnce(t *testing.T) {
	failed := false
	start := time.Now()
	r := Run(context.Background(), Target{Host: "127.0.0.1", Port: 1, IsAddr: true}, Options{
		NoPath: true, Timeout: 20 * time.Second,
		Progress: func(p Progress) {
			if p.Active == LayerDNS && !failed {
				failed = true
				panic("staged")
			}
		},
	})
	if took := time.Since(start); !failed || took > 10*time.Second {
		t.Errorf("staged %v, took %s", failed, took)
	}
	if r.ExitCode() != exitUnknown {
		t.Errorf("exit %d: %s", r.ExitCode(), r.Verdict)
	}
}
