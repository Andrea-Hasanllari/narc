package hostdetail

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

// testCA mints certificates for the tests below. Nothing here touches the
// network or the host's trust store.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "narc test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

// leaf issues a server certificate. A nil ca makes it self-signed.
func (ca *testCA) leaf(t *testing.T, cn string, notAfter time.Time, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-2 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	parent, signer := tmpl, key
	if ca != nil {
		parent, signer = ca.cert, ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}
}

// sniServer serves site to a client that names it and placeholder to one that
// names nothing — which is how every CDN and shared host on the internet
// behaves, and what narc got wrong.
func sniServer(t *testing.T, site string, siteCert, placeholder tls.Certificate) int {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.ServerName == site {
				return &siteCert, nil
			}
			return &placeholder, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// The regression test for the bug that had `narc why www.google.com:443`
// report Google's certificate as self-signed and issued by "invalid2.invalid":
// narc dialled the address, sent no SNI, and described the placeholder.
func TestProbeCertSendsSNIAndGetsTheRealCertificate(t *testing.T) {
	ca := newTestCA(t)
	site := ca.leaf(t, "site.test", time.Now().Add(time.Hour), "site.test")
	placeholder := (*testCA)(nil).leaf(t, "invalid.invalid", time.Now().Add(time.Hour))
	port := sniServer(t, "site.test", site, placeholder)

	c, ok, _ := probeCert(context.Background(), "127.0.0.1", "site.test", port, time.Second)
	if !ok {
		t.Fatal("no certificate from a TLS port")
	}
	if c.Subject != "site.test" {
		t.Errorf("subject = %q: narc described the placeholder, not the site it was asked about", c.Subject)
	}
	if !c.SNI {
		t.Error("SNI not recorded as sent for a hostname")
	}
	if c.SelfSigned {
		t.Error("a CA-signed certificate reported as self-signed")
	}
	// The test CA is not in the host's store, so the honest answer is "unknown
	// authority" — and specifically not "ok", and not a name mismatch.
	if c.Trust != TrustUnknownAuthority {
		t.Errorf("trust = %q, want %q", c.Trust, TrustUnknownAuthority)
	}
}

// Reached by address there is no name to send. narc must say that this is the
// nameless-client certificate rather than present it as the site's.
func TestProbeCertByAddressSendsNoSNI(t *testing.T) {
	ca := newTestCA(t)
	site := ca.leaf(t, "site.test", time.Now().Add(time.Hour), "site.test")
	placeholder := (*testCA)(nil).leaf(t, "invalid.invalid", time.Now().Add(time.Hour))
	port := sniServer(t, "site.test", site, placeholder)

	c, ok, _ := probeCert(context.Background(), "127.0.0.1", "127.0.0.1", port, time.Second)
	if !ok {
		t.Fatal("no certificate")
	}
	if c.SNI {
		t.Error("SNI recorded as sent for an IP literal; crypto/tls never sends one")
	}
	if c.Subject != "invalid.invalid" {
		t.Errorf("subject = %q, want the placeholder", c.Subject)
	}
	if c.Trust != TrustNameMismatch {
		t.Errorf("trust = %q, want %q", c.Trust, TrustNameMismatch)
	}
}

// A blind sweep has no name, so it must judge nothing rather than guess.
func TestScanCertsWithoutANameVerifiesNothing(t *testing.T) {
	cert := (*testCA)(nil).leaf(t, "whatever", time.Now().Add(time.Hour))
	port := sniServer(t, "unused", cert, cert)
	certs := ScanCertsFor(context.Background(), "127.0.0.1", "", []int{port}, time.Second)
	if len(certs) != 1 {
		t.Fatalf("got %d certs, want 1", len(certs))
	}
	if certs[0].Trust != TrustUnchecked {
		t.Errorf("trust = %q on a blind scan, want unchecked", certs[0].Trust)
	}
}

func TestVerifyChain(t *testing.T) {
	ca := newTestCA(t)
	other := newTestCA(t)
	now := time.Now()
	good := ca.leaf(t, "site.test", now.Add(time.Hour), "site.test", "10.1.2.3")
	selfSigned := (*testCA)(nil).leaf(t, "site.test", now.Add(time.Hour), "site.test")
	expired := ca.leaf(t, "site.test", now.Add(-time.Minute), "site.test")

	cases := []struct {
		name  string
		cert  tls.Certificate
		host  string
		roots *x509.CertPool
		want  Trust
	}{
		{"trusted and named", good, "site.test", ca.pool, TrustOK},
		{"trusted, by IP SAN", good, "10.1.2.3", ca.pool, TrustOK},
		{"wrong name", good, "other.test", ca.pool, TrustNameMismatch},
		{"wrong name beats unknown issuer", good, "other.test", other.pool, TrustNameMismatch},
		{"issuer not trusted here", good, "site.test", other.pool, TrustUnknownAuthority},
		{"self-signed", selfSigned, "site.test", ca.pool, TrustSelfSigned},
		{"expired", expired, "site.test", ca.pool, TrustExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, why := verifyChain([]*x509.Certificate{tc.cert.Leaf}, tc.host, now, tc.roots)
			if got != tc.want {
				t.Errorf("trust = %q (%s), want %q", got, why, tc.want)
			}
			if got != TrustOK && why == "" {
				t.Error("a failed verification must say why")
			}
		})
	}
}

// F57: a server that accepts and then says nothing is a handshake that ran out
// of time — reported as such, not as a port without TLS.
func TestAHandshakeThatBreaksOffIsNoWishForACertificate(t *testing.T) {
	leaf := (*testCA)(nil).leaf(t, "site.test", time.Now().Add(time.Hour))
	for _, silent := range []bool{false, true} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var w net.Conn = c
			if silent {
				w = noAlerts{c}
			}
			tls.Server(w, &tls.Config{Certificates: []tls.Certificate{leaf}, MaxVersion: tls.VersionTLS12, ClientAuth: tls.RequireAnyClientCert}).Handshake()
		}()
		c, ok, _ := probeCert(context.Background(), "127.0.0.1", "", ln.Addr().(*net.TCPAddr).Port, 2*time.Second)
		ln.Close()
		if !ok || c.RefusedWithoutClientCert == silent || (c.BrokeOff != "") != silent {
			t.Errorf("silent=%v: ok=%v %+v", silent, ok, c)
		}
	}
}

// noAlerts is a server that hangs up without saying why.
type noAlerts struct{ net.Conn }

func (c noAlerts) Write(b []byte) (int, error) {
	if len(b) > 0 && b[0] == 21 { // a TLS alert record
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func TestProbeCertTimeoutIsLate(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // hold it open, silent
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	_, ok, late := probeCert(context.Background(), "127.0.0.1", "", port, 300*time.Millisecond)
	if ok || !late {
		t.Errorf("silent server: ok=%v late=%v, want false, true", ok, late)
	}

	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	cport := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	if _, ok, late := probeCert(context.Background(), "127.0.0.1", "", cport, 300*time.Millisecond); ok || late {
		t.Errorf("refused port: ok=%v late=%v, want false, false", ok, late)
	}
}

func TestCertificateNamesCannotDriveATerminal(t *testing.T) {
	ca := newTestCA(t)
	evil := ca.leaf(t, "a\x1b]0;x\x07b", time.Now().Add(time.Hour), "ok.example")
	c, isTLS, _ := probeCert(context.Background(), "127.0.0.1", "", sniServer(t, "x", evil, evil), time.Second)
	if !isTLS || c.Subject != "a]0;xb" {
		t.Errorf("tls=%v subject=%q", isTLS, c.Subject)
	}
}

// probeCert reads one port's certificate. late is true when the handshake
// was cut off by the deadline rather than refused or answered in plain text.
func probeCert(ctx context.Context, ip, serverName string, port int, timeout time.Duration) (c Cert, ok, late bool) {
	c, late, err := handshake(ctx, ip, serverName, port, timeout)
	return c, err == nil, late
}

// What a failed handshake proves: an alert, that the port speaks TLS; an answer
// in plain text, that it does not; a closed connection, neither.
func TestWhatAFailedHandshakeProves(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	refuse := func(cfg *tls.Config) func(net.Conn) {
		return func(c net.Conn) { tls.Server(c, cfg).Handshake() }
	}
	for name, tc := range map[string]struct {
		serve func(net.Conn)
		alert string
		plain bool
		wrong string // what narc could not read
	}{
		"no certificate": {refuse(&tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return nil, errors.New("none for that name")
		}}), "internal error", false, ""},
		"old versions only": {refuse(&tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}), "protocol version not supported", false, ""},
		"other protocol": {func(c net.Conn) {
			c.Read(make([]byte, 4096))
			c.Write([]byte{21, 3, 3, 0, 2, 2, 120})
		}, "no application protocol", false, ""},
		"plain text": {func(c net.Conn) {
			c.Read(make([]byte, 4096))
			io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
		}, "", true, ""},
		"closed": {func(c net.Conn) { c.Read(make([]byte, 4096)) }, "", false, ""},
		"reset":  {func(c net.Conn) { c.(*net.TCPConn).SetLinger(0) }, "", false, ""},
		// The server is fine for others, and Go does not take its certificate (F204).
		"unreadable certificate": {refuse(&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{{0x30, 0}}, PrivateKey: key}}}),
			"", false, "failed to parse certificate from server: x509: malformed tbs certificate"},
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			if c, err := ln.Accept(); err == nil {
				tc.serve(c)
				c.Close()
			}
		}()
		port := ln.Addr().(*net.TCPAddr).Port
		certs, late, errs := scanCerts(context.Background(), "127.0.0.1", "site.test", []int{port}, 2*time.Second)
		ln.Close()
		if len(certs) > 0 || len(late) > 0 || errs[port] == nil {
			t.Errorf("%s: certs %v, late %v, errs %v", name, certs, late, errs)
			continue
		}
		if a, p := TLSAlert(errs[port]), TLSPlainText(errs[port]); a != tc.alert || p != tc.plain {
			t.Errorf("%s: alert %q, plain text %v, from: %v", name, a, p, errs[port])
		}
		if got := TLSUnreadable(errs[port]); got != tc.wrong {
			t.Errorf("%s: could not read %q, want %q", name, got, tc.wrong)
		}
	}
}

// Go has only words for these faults, so a new Go that says it differently must
// fail here (F204).
func TestWhatNoClientAccepts(t *testing.T) {
	key := func(bits int) crypto.Signer {
		if bits == 0 {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			return k
		}
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	flip := func(c net.Conn) net.Conn { return &flipper{Conn: c} }
	same := func(c net.Conn) net.Conn { return c }
	for name, tc := range map[string]struct {
		bits    int
		wrong   bool
		version uint16
		wrap    func(net.Conn) net.Conn
		want    string
	}{
		"right key":          {0, false, tls.VersionTLS13, same, ""},
		"ecdsa, tls 1.3":     {0, true, tls.VersionTLS13, same, WrongKey},
		"ecdsa, tls 1.2":     {0, true, tls.VersionTLS12, same, WrongKey},
		"rsa, tls 1.3":       {2048, true, tls.VersionTLS13, same, WrongKey},
		"rsa, tls 1.2":       {2048, true, tls.VersionTLS12, same, WrongKey},
		"damaged on the way": {0, false, tls.VersionTLS13, flip, "its answer was damaged or changed"},
	} {
		own, signer := key(tc.bits), crypto.Signer(nil)
		if signer = own; tc.wrong {
			signer = key(tc.bits)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, own.Public(), own)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			if c, err := ln.Accept(); err == nil {
				tls.Server(tc.wrap(c), &tls.Config{MaxVersion: tc.version,
					Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: signer}}}).Handshake()
				c.Close()
			}
		}()
		_, late, err := handshake(context.Background(), "127.0.0.1", "site.test", ln.Addr().(*net.TCPAddr).Port, 2*time.Second)
		ln.Close()
		if late || TLSBroken(err) != tc.want || TLSUnreadable(err) != "" {
			t.Errorf("%s: late %v, broken %q, unreadable %q, from: %v", name, late, TLSBroken(err), TLSUnreadable(err), err)
		}
	}
	// Go's own limit, which other clients may not have.
	short := errors.New("tls: invalid signature by the server certificate: crypto/rsa: 768-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)")
	if TLSBroken(short) != "" || TLSUnreadable(short) == "" {
		t.Errorf("a short key: broken %q, unreadable %q", TLSBroken(short), TLSUnreadable(short))
	}
}

// flipper changes a byte near the end of the first thing written.
type flipper struct {
	net.Conn
	done bool
}

func (f *flipper) Write(b []byte) (int, error) {
	if !f.done {
		f.done = true
		b = append([]byte{}, b...)
		b[len(b)-3] ^= 0xff
	}
	return f.Conn.Write(b)
}
