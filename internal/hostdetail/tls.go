package hostdetail

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strconv"
	"sync"
	"time"
)

// ScanCerts attempts a TLS handshake on every given port in parallel; ports
// that aren't actually TLS just time out/fail and are silently dropped, so
// this is safe to run blind against every open port rather than a curated
// list of "TLS ports" that would miss anything non-standard.
//
// Exported for `narc doctor`, which wants certificate expiry without paying for
// the nmap service scan that Probe also runs.
func ScanCerts(ctx context.Context, ip string, ports []int, timeout time.Duration) []Cert {
	var (
		mu    sync.Mutex
		certs []Cert
		wg    sync.WaitGroup
	)
	for _, port := range ports {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			c, ok := probeCert(ctx, ip, port, timeout)
			if !ok {
				return
			}
			mu.Lock()
			certs = append(certs, c)
			mu.Unlock()
		}(port)
	}
	wg.Wait()
	return certs
}

func probeCert(ctx context.Context, ip string, port int, timeout time.Duration) (Cert, bool) {
	d := net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(&d, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)),
		&tls.Config{InsecureSkipVerify: true, ServerName: ip})
	if err != nil {
		return Cert{}, false
	}
	defer conn.Close()

	chain := conn.ConnectionState().PeerCertificates
	if len(chain) == 0 {
		return Cert{}, false
	}
	leaf := chain[0]
	c := Cert{
		Port:      port,
		Subject:   leaf.Subject.CommonName,
		Issuer:    leaf.Issuer.CommonName,
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		SANs:      leaf.DNSNames,
	}
	if c.Subject == "" {
		c.Subject = leaf.Subject.String()
	}
	if c.Issuer == "" {
		c.Issuer = leaf.Issuer.String()
	}
	c.SelfSigned = isSelfSigned(leaf)
	return c, true
}

// isSelfSigned checks whether cert's own public key produced its signature.
// CheckSignatureFrom is the wrong tool here — it also requires CA/KeyUsage
// bits that a plain self-signed server leaf typically doesn't set, and would
// misreport correctly self-signed certs as not-self-signed. CheckSignature
// verifies just the cryptography, which is exactly the self-signed question.
func isSelfSigned(cert *x509.Certificate) bool {
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}
