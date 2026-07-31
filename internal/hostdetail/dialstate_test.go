package hostdetail

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// ⑲: "closed" is a claim that something answered and said no. Silence is a
// different fact and belongs under a different word. These errors are produced
// by real dials wherever the environment can produce them, because the whole
// finding is that narc was mapping real error conditions onto the wrong label.

func TestDialStateFromRealRefusal(t *testing.T) {
	// Bind and immediately close, so the port is genuinely nobody's and the
	// kernel answers with RST rather than dropping the SYN.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	_, err = net.DialTimeout("tcp", addr, 2*time.Second)
	if err == nil {
		t.Skip("something claimed the port between close and dial")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Skipf("this host does not refuse loopback connects with ECONNREFUSED: %v", err)
	}
	if got := dialState(err); got != "closed" {
		t.Errorf("dialState(real refusal) = %q, want %q", got, "closed")
	}
}

func TestDialStateFromRealTimeout(t *testing.T) {
	// 203.0.113.0/24 is TEST-NET-3 (RFC 5737) and is not routed. A dial to it
	// with a short timeout is the closest thing to a dropped SYN available
	// without a firewall — and if this network answers for it, skip rather
	// than assert something untrue about the environment.
	_, err := net.DialTimeout("tcp", "203.0.113.1:80", 300*time.Millisecond)
	if err == nil {
		t.Skip("203.0.113.1:80 answered; this network is not RFC 5737-clean")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Skipf("dial to TEST-NET-3 failed without a timeout (%v) — no silent drop here", err)
	}
	if got := dialState(err); got != "filtered" {
		t.Errorf("dialState(real timeout) = %q, want %q", got, "filtered")
	}
}

func TestDialStateClassification(t *testing.T) {
	// The full mapping, including the errors this host can't be made to produce
	// on demand. Wrapped in *net.OpError the way the dialer really returns them.
	op := func(e error) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: e}
	}
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"refused is a real answer", op(syscall.ECONNREFUSED), "closed"},
		{"host unreachable", op(syscall.EHOSTUNREACH), "unreachable"},
		{"network unreachable", op(syscall.ENETUNREACH), "unreachable"},
		{"our own budget ran out", op(context.DeadlineExceeded), "unknown"},
		{"our own cancellation", op(context.Canceled), "unknown"},
		{"connection reset", op(syscall.ECONNRESET), "closed"},
		{"unrecognised", op(errors.New("something else")), "closed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := dialState(tt.err); got != tt.want {
				t.Errorf("dialState(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

func TestDialStateTimeoutBeatsEverything(t *testing.T) {
	// A timeout wrapped in an OpError still has to read as filtered: net.Error's
	// Timeout() is the signal, and OpError forwards it. If this regresses, every
	// dropped SYN goes back to being reported as a closed port.
	e := &net.OpError{Op: "dial", Net: "tcp", Err: &timeoutErr{}}
	if got := dialState(e); got != "filtered" {
		t.Errorf("dialState(wrapped timeout) = %q, want %q", got, "filtered")
	}
}

type timeoutErr struct{}

func (*timeoutErr) Error() string   { return "i/o timeout" }
func (*timeoutErr) Timeout() bool   { return true }
func (*timeoutErr) Temporary() bool { return true }

func TestGrabBannerReportsRefusedAsClosed(t *testing.T) {
	// End to end through the real function: a port nobody is on comes back
	// "closed" (it refused), not "open", and carries no banner.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	ln.Close()

	s := grabBanner(context.Background(), "127.0.0.1", addr.Port)
	if s.State == "open" {
		t.Fatalf("closed port reported open: %+v", s)
	}
	if s.State != "closed" {
		t.Errorf("state = %q, want %q", s.State, "closed")
	}
	if s.Banner != "" {
		t.Errorf("banner from a closed port: %q", s.Banner)
	}
	if s.Port != addr.Port {
		t.Errorf("port = %d, want %d", s.Port, addr.Port)
	}
}

func TestGrabBannerReportsOpen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-narc_test\r\n"))
			c.Close()
		}
	}()

	s := grabBanner(context.Background(), "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	if s.State != "open" {
		t.Errorf("state = %q, want open", s.State)
	}
	if s.Banner != "SSH-2.0-narc_test" {
		t.Errorf("banner = %q", s.Banner)
	}
}
