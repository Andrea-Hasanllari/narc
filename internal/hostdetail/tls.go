package hostdetail

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/plain"
)

// Trust is what verifying a certificate actually established. It is separate
// from expiry on purpose: "not expired" used to be printed as "valid", which is
// a much larger claim than a date comparison supports. A certificate for the
// wrong name, or signed by nobody this host trusts, is not expired and is not
// valid either.
type Trust string

const (
	// TrustUnchecked: narc had no name to verify against (a blind sweep of a
	// host's ports), so it read the certificate and judged nothing.
	TrustUnchecked Trust = ""
	// TrustOK: chains to a root in this host's trust store and covers the name.
	TrustOK Trust = "ok"
	// TrustNameMismatch: a real certificate, for somebody else.
	TrustNameMismatch Trust = "name-mismatch"
	// TrustUnknownAuthority: signed by an authority this host does not trust —
	// a private CA, or a server that is not sending its intermediate.
	TrustUnknownAuthority Trust = "unknown-authority"
	// TrustSelfSigned: signed by itself, so no trust store can vouch for it.
	TrustSelfSigned Trust = "self-signed"
	// TrustExpired: outside its validity window.
	TrustExpired Trust = "expired"
	// TrustInvalid: failed verification some other way; TrustErr says how.
	TrustInvalid Trust = "invalid"
)

// ScanCerts attempts a TLS handshake on every given port in parallel; ports
// that aren't actually TLS just time out/fail and are silently dropped, so
// this is safe to run blind against every open port rather than a curated
// list of "TLS ports" that would miss anything non-standard.
//
// Exported for `narc doctor`, which wants certificate expiry without paying for
// service identification. It sends no SNI and verifies nothing, because it has
// no name to do either with — see ScanCertsFor.
func ScanCerts(ctx context.Context, ip string, ports []int, timeout time.Duration) []Cert {
	return ScanCertsFor(ctx, ip, "", ports, timeout)
}

// ScanCertsFor is ScanCerts for a caller that knows what the user typed.
//
// serverName is that name, and it matters twice. It goes out as SNI, without
// which a server that hosts more than one site answers with a placeholder — or
// refuses the handshake — so narc would be describing a certificate nobody is
// ever served. And it is what the certificate is verified against. The dial
// still goes to ip: that is the address the rest of the walk measured.
func ScanCertsFor(ctx context.Context, ip, serverName string, ports []int, timeout time.Duration) []Cert {
	certs, _ := scanCerts(ctx, ip, serverName, ports, timeout)
	return certs
}

// scanCerts is ScanCertsFor that also returns the ports whose handshake ran
// out of time. No certificate from those ports means "narc could not tell",
// not "not TLS": a slow server (expired.badssl.com takes 1–2 s just to accept
// the TCP connection) used to be reported as plain text, and its expired
// certificate as healthy.
func scanCerts(ctx context.Context, ip, serverName string, ports []int, timeout time.Duration) ([]Cert, []int) {
	var (
		mu       sync.Mutex
		certs    []Cert
		timedOut []int
		wg       sync.WaitGroup
	)
	// A handshake is a kilobyte and a half the device did not ask for.
	for _, port := range withoutOT(ports) {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			c, ok, late := probeCert(ctx, ip, serverName, port, timeout)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case ok:
				certs = append(certs, c)
			case late:
				timedOut = append(timedOut, port)
			}
		}(port)
	}
	wg.Wait()
	sort.Ints(timedOut)
	return certs, timedOut
}

// probeCert reads one port's certificate. late is true when the handshake
// was cut off by the deadline rather than refused or answered in plain text.
func probeCert(ctx context.Context, ip, serverName string, port int, timeout time.Duration) (c Cert, ok, late bool) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Verification is done by hand below rather than by the handshake, because
	// a failed handshake hands back no certificate — and the certificate that
	// failed is exactly the one worth describing.
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	// crypto/tls omits the SNI extension when ServerName is an IP literal, so
	// only a real name is worth setting.
	sni := serverName != "" && net.ParseIP(serverName) == nil
	if sni {
		cfg.ServerName = serverName
	}

	d := tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		// Ask the context, not the error: a dialer timeout is a context
		// deadline, and the error text differs by where it struck (R3).
		var ne net.Error
		late = ctx.Err() != nil || (errors.As(err, &ne) && ne.Timeout())
		return Cert{}, false, late
	}
	conn := raw.(*tls.Conn)
	defer conn.Close()

	state := conn.ConnectionState()
	chain := state.PeerCertificates
	if len(chain) == 0 {
		return Cert{}, false, false
	}
	leaf := chain[0]
	c = Cert{
		Port:       port,
		Subject:    leaf.Subject.CommonName,
		Issuer:     leaf.Issuer.CommonName,
		NotBefore:  leaf.NotBefore,
		NotAfter:   leaf.NotAfter,
		ALPN:       state.NegotiatedProtocol,
		ChainLen:   len(chain),
		SNI:        sni,
		ServerName: serverName,
	}
	if c.Subject == "" {
		c.Subject = leaf.Subject.String()
	}
	if c.Issuer == "" {
		c.Issuer = leaf.Issuer.String()
	}
	// Whoever made the certificate chose these.
	c.Subject, c.Issuer = plain.Text(c.Subject), plain.Text(c.Issuer)
	c.SANs = make([]string, len(leaf.DNSNames))
	for i, name := range leaf.DNSNames {
		c.SANs[i] = plain.Text(name)
	}
	c.SelfSigned = isSelfSigned(leaf)
	if serverName != "" {
		c.Trust, c.TrustErr = verifyChain(chain, serverName, time.Now(), nil)
		c.TrustErr = plain.Text(c.TrustErr)
	}
	return c, true, false
}

// verifyChain does what the handshake would have done had narc let it, and
// names the way it failed.
//
// roots is nil for the host's own trust store; tests pass their own.
//
// The order of the checks is the order of blame. A certificate for the wrong
// name is wrong whoever signed it, so the name is judged first and on its own —
// otherwise a private-CA certificate for the wrong host would report only the
// CA, and the user would install a root and still be refused.
func verifyChain(chain []*x509.Certificate, name string, now time.Time, roots *x509.CertPool) (Trust, string) {
	leaf := chain[0]
	if now.After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return TrustExpired, "outside its validity window"
	}
	if err := leaf.VerifyHostname(name); err != nil {
		return TrustNameMismatch, err.Error()
	}

	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
	})
	if err == nil {
		return TrustOK, ""
	}

	var (
		unknown x509.UnknownAuthorityError
		invalid x509.CertificateInvalidError
	)
	switch {
	case errors.As(err, &unknown):
		if isSelfSigned(leaf) {
			return TrustSelfSigned, err.Error()
		}
		return TrustUnknownAuthority, err.Error()
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		// The leaf's own dates passed above, so this is something further up
		// the chain that has lapsed.
		return TrustExpired, "a certificate in the chain has expired"
	}
	return TrustInvalid, err.Error()
}

// isSelfSigned checks whether cert's own public key produced its signature.
// CheckSignatureFrom is the wrong tool here — it also requires CA/KeyUsage
// bits that a plain self-signed server leaf typically doesn't set, and would
// misreport correctly self-signed certs as not-self-signed. CheckSignature
// verifies just the cryptography, which is exactly the self-signed question.
func isSelfSigned(cert *x509.Certificate) bool {
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}
