// Package hostdetail implements narc's single-host drill-down: service/version
// detection on already-known open ports, TLS certificate inspection, and an
// opt-in OS fingerprint. It wraps nmap for version detection (falling back to
// a raw banner grab when nmap isn't installed) and uses Go's native TLS stack
// for certificates — no shelling out needed there.
package hostdetail

import (
	"context"
	"sync"
	"time"
)

// Service is one probed port's service identification.
type Service struct {
	Port      int
	Proto     string
	State     string // open | closed | filtered
	Name      string // e.g. "ssh", "https" — from nmap or a well-known-port guess
	Product   string // e.g. "OpenSSH" (nmap only)
	Version   string // e.g. "8.9p1" (nmap only)
	ExtraInfo string
	Banner    string // first line read back when nmap is unavailable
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
}

// DaysLeft is how many whole days remain until the cert expires (negative if expired).
func (c Cert) DaysLeft() int {
	return int(time.Until(c.NotAfter).Hours() / 24)
}

// OSMatch is one candidate from nmap's OS fingerprint.
type OSMatch struct {
	Name     string
	Accuracy int
}

// Report is everything gathered about one host in a single Probe call.
type Report struct {
	IP            string
	Services      []Service
	Certs         []Cert
	NmapAvailable bool
	ProbedAt      time.Time
}

// Options tunes a Probe.
type Options struct {
	Timeout time.Duration // per-port dial/handshake timeout; zero = sane default
}

func (o Options) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return 1500 * time.Millisecond
}

// Probe runs service and TLS-cert detection on the given ports in parallel and
// returns once both finish (or ctx is done).
func Probe(ctx context.Context, ip string, ports []int, opts Options) *Report {
	r := &Report{IP: ip, ProbedAt: time.Now()}
	if len(ports) == 0 {
		return r
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		r.Services, r.NmapAvailable = scanServices(ctx, ip, ports)
	}()
	go func() {
		defer wg.Done()
		r.Certs = scanCerts(ctx, ip, ports, opts.timeout())
	}()
	wg.Wait()
	return r
}
