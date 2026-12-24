package hostdetail

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/group"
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

// ErrCertUnread wraps every reason why narc can't say what certificate a port
// has, or that it has none.
var ErrCertUnread = errors.New("certificate not read")

// ReadCert reads the certificate of one port, without a name to send or to
// verify. ok is false when the port answered and doesn't speak TLS. Not getting
// an answer is an error, because that port may well have a certificate.
func ReadCert(ctx context.Context, ip string, port int, timeout time.Duration) (c Cert, ok bool, err error) {
	if IsOT(port) {
		return Cert{}, false, fmt.Errorf("%w: narc sends nothing to an industrial port", ErrCertUnread)
	}
	c, late, err := handshake(ctx, ip, "", port, timeout)
	var op *net.OpError
	switch {
	case err == nil:
		return c, true, nil
	case late:
		return Cert{}, false, fmt.Errorf("%w: no answer to a TLS handshake in %s", ErrCertUnread, timeout)
	case errors.As(err, &op) && op.Op == "dial":
		return Cert{}, false, fmt.Errorf("%w: %w", ErrCertUnread, op.Err)
	case TLSAlert(err) != "":
		return Cert{}, false, fmt.Errorf("%w: it refused narc's handshake: %w", ErrCertUnread, err)
	}
	return Cert{}, false, nil
}

// TLSAlert is the reason a server gave for refusing a handshake, or "" when it
// gave none. Only a TLS server sends an alert, so this port speaks TLS.
func TLSAlert(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" {
		return strings.TrimPrefix(op.Err.Error(), "tls: ")
	}
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return strings.TrimPrefix(alert.Error(), "tls: ")
	}
	return ""
}

// TLSPlainText is true when a handshake was answered with something that is not
// TLS. A connection that was only closed proves nothing.
func TLSPlainText(err error) bool {
	var notTLS tls.RecordHeaderError
	return errors.As(err, &notTLS)
}

// TLSUnreadable is why narc could not use what a server answered to a handshake:
// a certificate that Go does not parse, or a version that narc did not offer. It
// is "" when the server refused, spoke plain text, or the connection ended, and
// for what TLSBroken knows.
func TLSUnreadable(err error) string {
	var op *net.OpError
	switch {
	case err == nil, TLSAlert(err) != "", TLSPlainText(err), TLSBroken(err) != "",
		errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed),
		errors.As(err, &op) && op.Op != "local error": // what crypto/tls calls its own objection
		return ""
	}
	return plain.Text(strings.TrimPrefix(err.Error(), "tls: ")) // it can quote the server
}

// WrongKey is what TLSBroken says of a server that cannot prove its certificate.
const WrongKey = "its private key does not belong to its certificate"

// TLSBroken is the fault that a failed handshake proves, one that every client
// runs into, or "". crypto/tls has no types for these, only words. A signature
// that Go declines to check, by a short RSA key for example, is no such proof.
func TLSBroken(err error) string {
	if err == nil {
		return ""
	}
	has := func(s string) bool { return strings.Contains(err.Error(), s) }
	switch {
	case has("tls: invalid signature by the server certificate: ") &&
		(has("verification failure") || has(rsa.ErrVerification.Error()) || has(": expected an ")):
		return WrongKey
	case has("tls: bad record MAC"), has("tls: invalid server finished hash"),
		has("tls: server's Finished message was incorrect"), has("tls: downgrade attempt detected"):
		return "its answer was damaged or changed"
	}
	return ""
}

// ScanCertsFor attempts a TLS handshake on every given port in parallel. Ports
// that aren't TLS are left out, so it can run against every open port and not
// only the ones that usually have a certificate.
//
// serverName is what the user typed, and it matters twice. It goes out as SNI, without
// which a server that hosts more than one site answers with a placeholder — or
// refuses the handshake — so narc would be describing a certificate nobody is
// ever served. And it is what the certificate is verified against. The dial
// still goes to ip: that is the address the rest of the walk measured.
func ScanCertsFor(ctx context.Context, ip, serverName string, ports []int, timeout time.Duration) []Cert {
	certs, _, _ := scanCerts(ctx, ip, serverName, ports, timeout)
	return certs
}

// scanCerts is ScanCertsFor that also returns why the other ports gave none, and
// apart from those the ports whose handshake ran out of time. No certificate from those ports means "narc could not tell",
// not "not TLS": a slow server (expired.badssl.com takes 1–2 s just to accept
// the TCP connection) used to be reported as plain text, and its expired
// certificate as healthy.
func scanCerts(ctx context.Context, ip, serverName string, ports []int, timeout time.Duration) ([]Cert, []int, map[int]error) {
	var (
		mu       sync.Mutex
		certs    []Cert
		timedOut []int
		errs     = map[int]error{}
		wg       group.Group
	)
	// A handshake is a kilobyte and a half the device did not ask for.
	for _, port := range withoutOT(ports) {
		wg.Go(func() {
			c, late, err := handshake(ctx, ip, serverName, port, timeout)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				certs = append(certs, c)
			case late:
				timedOut = append(timedOut, port)
			default:
				errs[port] = err
			}
		})
	}
	wg.Wait()
	sort.Ints(timedOut)
	return certs, timedOut, errs
}

// handshake reads one port's certificate, or returns why there is none. late is
// true when it was cut off by the deadline, not refused or answered in plain text.
func handshake(ctx context.Context, ip, serverName string, port int, timeout time.Duration) (c Cert, late bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Verification is done by hand below rather than by the handshake, because
	// a failed handshake hands back no certificate — and the certificate that
	// failed is exactly the one worth describing.
	var (
		sent  []*x509.Certificate
		asked bool // the server wants a certificate from the client
	)
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			for _, der := range raw {
				if c, err := x509.ParseCertificate(der); err == nil {
					sent = append(sent, c)
				}
			}
			return nil
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			asked = true
			return &tls.Certificate{}, nil // none, as without this function
		},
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
		if late || !asked || len(sent) == 0 {
			return Cert{}, late, err
		}
		// Over TLS 1.2 a server that insists on a client certificate ends the
		// handshake. Its own has arrived by then, and can be judged (F175).
	}
	var state tls.ConnectionState
	chain := sent
	if conn, ok := raw.(*tls.Conn); ok && err == nil {
		defer conn.Close()
		state = conn.ConnectionState()
		chain = state.PeerCertificates
	}
	if len(chain) == 0 {
		return Cert{}, false, errors.New("no certificate was sent")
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

		RefusedWithoutClientCert: err != nil && WantsClientCert(err),
	}
	if err != nil && !c.RefusedWithoutClientCert {
		c.BrokeOff = plain.Text(err.Error())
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
	return c, false, nil
}

// WantsClientCert is true for the TLS alerts that a server sends to a client
// without the certificate it asked for. It says so only of a server that did ask:
// some of these alerts have other causes as well. crypto/tls has no type for them.
func WantsClientCert(err error) bool {
	if err == nil {
		return false
	}
	_, alert, ok := strings.Cut(err.Error(), "remote error: tls: ")
	return ok && slices.ContainsFunc([]string{"certificate required", "bad certificate", "handshake failure", "unknown certificate", "access denied"},
		func(a string) bool { return strings.HasPrefix(alert, a) })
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
