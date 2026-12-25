package doctor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
)

// tlsListener serves a self-signed certificate on addr and returns where.
func tlsListener(t *testing.T, addr string, notAfter time.Time) netip.AddrPort {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "www.example"},
		NotBefore: notAfter.Add(-1000 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	return accept(t, ln, func(c net.Conn) { _ = c.(*tls.Conn).Handshake() })
}

// accept answers every connection until the test ends, and leaves no socket
// open after it: one that closed later gave TestNoFreeFilesIsNoVerdictOnTheNetwork
// the file that it had to do without.
func accept(t *testing.T, ln net.Listener, answer func(net.Conn)) netip.AddrPort {
	var wg sync.WaitGroup
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { defer c.Close(); answer(c) })
		}
	})
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

func plainListener(t *testing.T, addr string, answer func(net.Conn)) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return accept(t, ln, answer)
}

func judged(where ...netip.AddrPort) *Report {
	rep := &conns.Report{}
	for _, at := range where {
		rep.Sockets = append(rep.Sockets, conns.Socket{Proto: "tcp", State: "LISTEN", LocalAddr: at.Addr().String(), LocalPort: int(at.Port())})
	}
	r := &Report{}
	judgeLocalCerts(r, readLocalCerts(context.Background(), listenersOf(rep), 500*time.Millisecond))
	return r
}

// F107: the check dialled 127.0.0.1 whatever the listener's address was.
func TestAnExpiredCertificateIsFoundOnTheAddressItIsServedOn(t *testing.T) {
	at := tlsListener(t, "127.0.0.2:0", time.Now().Add(-5*time.Hour))
	r := judged(at)
	if len(r.Findings) != 1 || r.Findings[0].Severity != Critical || !strings.Contains(r.Findings[0].Title, "expired 5 hours ago") {
		t.Errorf("got %+v, ok %v", r.Findings, r.OK)
	}
}

func TestAListenerThatDoesNotAnswerIsNotCheckedRatherThanPlain(t *testing.T) {
	silent := plainListener(t, "127.0.0.1:0", func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }) // until narc gives up
	gone := netip.MustParseAddrPort("127.0.0.1:1")
	r := judged(silent, gone)
	if len(r.OK) != 0 || len(r.Skipped) != 1 || !strings.Contains(r.Skipped[0], silent.String()) || !strings.Contains(r.Skipped[0], gone.String()) {
		t.Errorf("ok %v, skipped %v", r.OK, r.Skipped)
	}
}

func TestAPlainListenerHasNoCertificate(t *testing.T) {
	r := judged(plainListener(t, "127.0.0.1:0", func(c net.Conn) { _, _ = c.Write([]byte("220 mail.example ESMTP\r\n")) }))
	if len(r.OK) != 1 || len(r.Skipped)+len(r.Findings) != 0 {
		t.Errorf("ok %v, skipped %v, findings %v", r.OK, r.Skipped, r.Findings)
	}
}

func TestListenersAreAskedWhereTheyListen(t *testing.T) {
	rep := &conns.Report{}
	for _, a := range []string{"0.0.0.0", "::", "192.0.2.7", "2001:db8::7", "127.0.0.1"} {
		rep.Sockets = append(rep.Sockets, conns.Socket{Proto: "tcp", State: "LISTEN", LocalAddr: a, LocalPort: 443})
	}
	var got []string
	for _, l := range listenersOf(rep) {
		got = append(got, l.at.String())
	}
	if want := "127.0.0.1:443 [::1]:443 192.0.2.7:443 [2001:db8::7]:443"; strings.Join(got, " ") != want {
		t.Errorf("got %v", got)
	}
}
