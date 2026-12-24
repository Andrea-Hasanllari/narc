// Package hostdetail implements narc's single-host drill-down: service/version
// detection on already-known open ports, TLS certificate inspection, and an
// opt-in OS fingerprint. It wraps nmap for version detection (falling back to
// a raw banner grab when nmap isn't installed) and uses Go's native TLS stack
// for certificates — no shelling out needed there.
package hostdetail

import (
	"context"
	"math"
	"os/exec"
	"slices"
	"sort"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/group"
	"github.com/Andrea-Hasanllari/narc/internal/words"
)

// Service is one probed port's service identification.
type Service struct {
	Port      int
	Proto     string
	State     string // open | closed | filtered
	Name      string // e.g. "ssh", "https" — from nmap or a well-known-port guess
	Product   string // e.g. "OpenSSH"
	Version   string // e.g. "8.9p1"
	ExtraInfo string
	Banner    string // first line the service said, sanitised for a terminal
	// Source says who identified it: "native" (narc's own probe), "nmap", or
	// "port" when nothing answered and the name is only the well-known guess.
	Source string
	// HTTPStatus is the status code an HTTP server answered narc's HEAD with,
	// or 0. A 502/503/504 is the difference between "the site is up" and "the
	// proxy is up and the thing behind it is not".
	HTTPStatus int
}

// Cert is a TLS certificate observed on one open port.
type Cert struct {
	Port       int
	Subject    string
	Issuer     string
	NotBefore  time.Time
	NotAfter   time.Time
	SANs       []string
	SelfSigned bool
	Err        string // set instead of the fields above if the handshake failed

	// ALPN is the application protocol the server chose ("h2", "http/1.1"), or
	// "" when it chose none. It identifies an HTTPS port without sending it a
	// single byte of HTTP.
	ALPN string
	// ChainLen is how many certificates the server sent. One, on a certificate
	// that is not self-signed, is the signature of a missing intermediate.
	ChainLen int
	// ServerName is the name narc verified against, and SNI whether it was sent
	// in the handshake — it is not for an IP literal, in which case this is the
	// certificate the server shows to nameless clients, which may not be the one
	// any real client is served.
	ServerName string
	SNI        bool
	// Trust is what verification established; TrustErr is the library's reason.
	Trust    Trust
	TrustErr string

	// RefusedWithoutClientCert: the server sent this certificate, asked for the
	// client's, and ended the handshake because narc has none.
	RefusedWithoutClientCert bool `json:"-"`

	// BrokeOff is why the handshake ended after the server asked for a client
	// certificate, when it did not say that this was the reason.
	BrokeOff string `json:"-"`
}

// DaysLeft is how many whole days remain until the cert expires, and negative
// from the moment it has. Rounding toward zero made a certificate that expired
// this morning one that "expires in 0 days" (F107).
func (c Cert) DaysLeft() int {
	return int(math.Floor(time.Until(c.NotAfter).Hours() / 24))
}

// ExpiredFor says how long ago the certificate expired: "5 hours", "12 days".
func (c Cert) ExpiredFor() string {
	hours := int(time.Since(c.NotAfter).Hours())
	switch {
	case hours < 1:
		return "less than an hour"
	case hours < 48:
		return words.Count(hours, "hour")
	}
	return words.Count(hours/24, "day")
}

// OSMatch is one candidate from nmap's OS fingerprint.
type OSMatch struct {
	Name     string
	Accuracy int
}

// Report is everything gathered about one host in a single Probe call.
type Report struct {
	IP       string
	Services []Service
	Certs    []Cert
	// TLSTimedOut lists the ports whose TLS handshake ran out of time: no
	// certificate from them means "could not tell", never "not TLS".
	TLSTimedOut []int
	// TLSErrs is why the other ports without a certificate have none. See
	// TLSAlert, TLSPlainText, TLSUnreadable and TLSBroken for what an error proves.
	TLSErrs       map[int]error `json:"-"`
	NmapAvailable bool          // nmap is installed here
	DeepScanned   bool          // and it was actually run for this report
	ProbedAt      time.Time
}

// Options tunes a Probe.
type Options struct {
	Timeout time.Duration // per-port dial/handshake timeout; zero = sane default
	// ServerName is the hostname the user typed, when there is one. It is sent
	// as SNI, used as the HTTP Host, and is what certificates are verified
	// against. Empty for a blind sweep, which then verifies nothing.
	ServerName string
	// Deep also runs `nmap -sV` where nmap is installed, for product and
	// version strings narc's own probe does not know. It costs seconds, so it
	// is for a drill-down someone asked for, never for a verdict.
	Deep bool
}

func (o Options) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return 1500 * time.Millisecond
}

// Probe identifies the service and reads the TLS certificate on each port.
//
// Identification is narc's own (see identify.go) and takes about one round trip
// per port. nmap is consulted only when opts.Deep asks for it: it used to be on
// the path of every call, which put a six-second floor under `narc why` and, on
// anything further than the LAN, ran out of budget and left the answer blank.
func Probe(ctx context.Context, ip string, ports []int, opts Options) *Report {
	r := &Report{IP: ip, ProbedAt: time.Now(), NmapAvailable: NmapInstalled()}
	if len(ports) == 0 {
		return r
	}

	// TLS first, because whether a port speaks TLS decides how to identify it.
	r.Certs, r.TLSTimedOut, r.TLSErrs = scanCerts(ctx, ip, opts.ServerName, ports, opts.timeout())
	sort.Slice(r.Certs, func(i, j int) bool { return r.Certs[i].Port < r.Certs[j].Port })
	certFor := map[int]*Cert{}
	for i := range r.Certs {
		certFor[r.Certs[i].Port] = &r.Certs[i]
	}

	r.Services = make([]Service, len(ports))
	var wg group.Group
	for i, port := range ports {
		wg.Go(func() { r.Services[i] = identify(ctx, ip, port, opts, certFor[port]) })
	}
	wg.Wait()
	sort.Slice(r.Services, func(i, j int) bool { return r.Services[i].Port < r.Services[j].Port })

	// nmap -sV sends what it knows of HTTP, TLS and more to a port it can't name.
	if deepPorts := withoutOT(ports); opts.Deep && r.NmapAvailable && len(deepPorts) > 0 {
		if deep, err := runNmapVersionScan(ctx, ip, deepPorts); err == nil {
			mergeDeep(r.Services, deep)
			r.DeepScanned = true
		}
	}
	return r
}

// withoutOT leaves out the industrial ports. narc connects to them and closes
// again; anything that would send bytes takes its ports from here (F104).
func withoutOT(ports []int) []int {
	return slices.DeleteFunc(slices.Clone(ports), IsOT)
}

// NmapInstalled reports whether nmap is on PATH. It is a fact about this
// machine, not about any one probe, so it is answered the same way whether or
// not there were ports to look at.
func NmapInstalled() bool {
	_, err := exec.LookPath("nmap")
	return err == nil
}

// mergeDeep lays nmap's product and version over narc's own identification
// wherever nmap knew more, and never lets it downgrade a port narc itself
// connected to: two observers disagreeing about "open" is narc's to report, not
// nmap's to overrule.
func mergeDeep(svcs, deep []Service) {
	byPort := map[int]Service{}
	for _, d := range deep {
		byPort[d.Port] = d
	}
	for i := range svcs {
		d, ok := byPort[svcs[i].Port]
		if !ok || d.State != "open" {
			continue
		}
		if d.Product != "" {
			svcs[i].Product, svcs[i].Version, svcs[i].ExtraInfo = d.Product, d.Version, d.ExtraInfo
			svcs[i].Source = "nmap"
		}
		if d.Name != "" && d.Name != "unknown" && (svcs[i].Name == "" || svcs[i].Name == "unknown") {
			svcs[i].Name = d.Name
		}
	}
}
