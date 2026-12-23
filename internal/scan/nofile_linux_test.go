//go:build linux

package scan

import (
	"context"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// limitFiles sets the soft limit for one test.
func limitFiles(t *testing.T, n uint64) {
	t.Helper()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: n, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old) })
}

// sweepFor sweeps a /25 of loopback for one listener and says whether it was found.
func sweepFor(t *testing.T, during func()) (found bool, err error) {
	t.Helper()
	ln, lerr := net.Listen("tcp", "127.0.0.100:0")
	if lerr != nil {
		t.Fatal(lerr)
	}
	defer ln.Close()
	o := DefaultOptions()
	o.Ping, o.ResolveNames, o.Timeout, o.Concurrency = false, false, 300*time.Millisecond, 128
	o.Ports = []int{ln.Addr().(*net.TCPAddr).Port}
	for p := 1; p < 40; p++ {
		o.Ports = append(o.Ports, p)
	}
	s, serr := New("127.0.0.0/25", o)
	if serr != nil {
		t.Fatal(serr)
	}
	during()
	for h := range s.Run(context.Background()) {
		found = found || (h.IP == "127.0.0.100" && h.Alive)
	}
	return found, s.Err()
}

// F105: a full network was reported as an empty one.
func TestSweepFitsIntoAFewFileDescriptors(t *testing.T) {
	found, err := sweepFor(t, func() { limitFiles(t, 128) })
	if !found || err != nil {
		t.Errorf("found=%v, err=%v", found, err)
	}
}

func TestSweepSaysWhenItCouldNotAsk(t *testing.T) {
	_, err := sweepFor(t, func() {
		limitFiles(t, 128)
		for { // someone else in this process took the rest
			f, err := os.Open("/dev/null")
			if err != nil {
				break
			}
			t.Cleanup(func() { f.Close() })
		}
	})
	if err == nil {
		t.Error("no file descriptor was free, and the sweep calls itself complete")
	}
}

func TestBudgetAlwaysLeavesRoomToWork(t *testing.T) {
	for _, limit := range []int{0, 20, 64, 256, 1024, 1 << 20} {
		for _, c := range []int{-1, 0, 1, 50, 5000} {
			hosts, dials := budget(c, limit)
			if hosts < 1 || dials < 1 || (limit > 64 && hosts*filesPerHost+dials+filesForNarc > limit) {
				t.Errorf("budget(%d, %d) = %d hosts, %d dials", c, limit, hosts, dials)
			}
		}
	}
	if hosts, _ := budget(50, 1024); hosts != 50 {
		t.Errorf("the default sweep got %d hosts at a time under a limit of 1024", hosts)
	}
}
