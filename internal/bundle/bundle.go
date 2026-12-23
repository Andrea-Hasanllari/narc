// Package bundle produces one file you can email off a plant floor.
//
// It exists for the case narc was built for and cannot finish alone: a site
// with no analyst on hand and no connectivity to reach one. The technician gets
// **one shot** at collection. Whatever narc didn't think to gather is gone until
// somebody drives back out, so this package is biased toward collecting the
// right things once rather than toward collecting cleverly.
//
// Three properties matter more than the file format:
//
//  1. **It records what narc could NOT determine.** An empty result and an
//     unattempted one look identical in a report, and that ambiguity is exactly
//     what wastes the second site visit. Every check narc skipped, every
//     capability it lacked, and every collector that failed is written down with
//     the reason and the fix — see Unknown.
//
//  2. **A model is a first-class consumer, not an afterthought.** summary.md is
//     written to be read cold by whoever or whatever opens it, with the evidence
//     kept beside the conclusions so a reader can disagree. The JSON alongside
//     it carries a schema version so a consumer can tell what it's looking at.
//
//  3. **Redaction is on by default.** This file leaves the site. It is a
//     deliberate design choice that redaction removes what *identifies* the site
//     and keeps what *diagnoses* it: RFC1918 addresses and internal hostnames
//     survive, because they are meaningless outside the plant and useless to
//     remove; public addresses are masked, and MACs keep their OUI (the vendor,
//     which diagnoses) and lose the device half (which identifies).
//
// The redaction pass runs over the *marshalled* JSON rather than over the typed
// structs. That is the important part: a field added to any collector later is
// redacted automatically instead of leaking because someone forgot to update a
// list here.
package bundle

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"github.com/Andrea-Hasanllari/narc/internal/jsonout"
	"github.com/Andrea-Hasanllari/narc/internal/words"
	"io"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Schema identifies the bundle layout. Consumers should check it before
// assuming field names.
const Schema = "narc.bundle/v1"

// Unknown is something narc could not establish, and is the field that makes
// this bundle worth more than a screenshot. "narc did not look" and "narc looked
// and found nothing" are different facts, and only one of them means you can
// stop worrying about it.
type Unknown struct {
	// What narc failed to establish, in the reader's terms.
	What string `json:"what"`
	// Why it failed: missing privilege, missing tool, a timeout, an argument
	// the operator didn't supply.
	Why string `json:"why"`
	// Fix is what would make this answerable on a second run — the single most
	// valuable line in the bundle when someone has to decide whether another
	// site visit is needed.
	Fix string `json:"fix,omitempty"`
}

// CollectorRun records that a collector ran at all, which is itself evidence.
type CollectorRun struct {
	Name    string        `json:"name"`
	File    string        `json:"file,omitempty"`
	OK      bool          `json:"ok"`
	Elapsed time.Duration `json:"elapsed_ns"`
	Error   string        `json:"error,omitempty"`
}

// Manifest is the bundle's table of contents and provenance.
type Manifest struct {
	Schema      string         `json:"schema"`
	NarcVersion string         `json:"narc_version"`
	Host        string         `json:"host,omitempty"`
	CollectedAt time.Time      `json:"collected_at"`
	Elapsed     time.Duration  `json:"elapsed_ns"`
	OS          string         `json:"os"`
	Arch        string         `json:"arch"`
	Redacted    bool           `json:"redacted"`
	Redaction   string         `json:"redaction_policy"`
	Collectors  []CollectorRun `json:"collectors"`
	Unknowns    []Unknown      `json:"unknowns"`
}

// file is one member of the archive.
type file struct {
	name string
	data []byte
}

// Builder accumulates collector output and writes the archive.
type Builder struct {
	Manifest Manifest
	files    []file
	redact   bool
	counts   redactCounts
}

type redactCounts struct {
	addrs, macs, creds int
}

// New starts a bundle. redact should default to true at every call site; the
// flag that turns it off is the one an operator must choose deliberately.
func New(version, host string, redact bool) *Builder {
	b := &Builder{redact: redact}
	b.Manifest = Manifest{
		Schema:      Schema,
		NarcVersion: version,
		Host:        host,
		CollectedAt: time.Now(),
		Redacted:    redact,
		Redaction:   redactionPolicy(redact),
	}
	return b
}

func redactionPolicy(redact bool) string {
	if !redact {
		return "none — credentials are still stripped, but addresses, hostnames and MACs are verbatim (--no-redact)"
	}
	return "credentials removed; public IP addresses masked; MAC device half masked (OUI kept); " +
		"private addresses and internal hostnames kept, because they diagnose the fault and do not identify the site"
}

// AddJSON marshals v, applies the redaction pass, and files it under name.
func (b *Builder) AddJSON(name string, v any) error {
	raw, err := jsonout.Marshal(v)
	if err != nil {
		return err
	}
	if b.redact {
		raw = b.redactJSON(raw)
	} else {
		raw = b.redactCredentialsOnly(raw)
	}
	b.files = append(b.files, file{name: name, data: append(raw, '\n')})
	return nil
}

// AddText files an already-rendered document (summary.md).
func (b *Builder) AddText(name, body string) {
	s := body
	if b.redact {
		s = b.redactString(s)
	} else {
		s = credPattern.ReplaceAllString(s, "$1://$2:***@")
	}
	b.files = append(b.files, file{name: name, data: []byte(s)})
}

// Unknown records something narc could not establish.
func (b *Builder) Unknown(what, why, fix string) {
	b.Manifest.Unknowns = append(b.Manifest.Unknowns, Unknown{What: what, Why: why, Fix: fix})
}

// Ran records a collector's outcome, successful or not. A collector that failed
// is recorded as an Unknown too: the bundle's whole point is that a gap is
// visible rather than silent.
func (b *Builder) Ran(name, fileName string, took time.Duration, err error) {
	r := CollectorRun{Name: name, File: fileName, OK: err == nil, Elapsed: took}
	if err != nil {
		r.Error = err.Error()
		b.Unknown(name+" data", err.Error(),
			"re-run `narc "+name+"` on the host and attach the output")
	}
	b.Manifest.Collectors = append(b.Manifest.Collectors, r)
}

// Write emits the .tar.gz. The manifest is written last so it can carry the
// final elapsed time and unknown list, but is named to sort first for a human
// listing the archive.
func (b *Builder) Write(w io.Writer) error {
	b.Manifest.Elapsed = time.Since(b.Manifest.CollectedAt)
	if err := b.maskManifest(); err != nil {
		return err
	}
	if b.redact {
		b.Manifest.Redaction += fmt.Sprintf(" [masked %s, %s, %s]",
			words.Count(b.counts.addrs, "address", "addresses"), words.Count(b.counts.macs, "MAC"),
			words.Count(b.counts.creds, "credential"))
	}

	mraw, err := json.MarshalIndent(b.Manifest, "", "  ")
	if err != nil {
		return err
	}
	all := append([]file{{name: "manifest.json", data: append(mraw, '\n')}}, b.files...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].name < all[j].name })

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, f := range all {
		hdr := &tar.Header{
			Name:    "narc-bundle/" + f.name,
			Mode:    0o644,
			Size:    int64(len(f.data)),
			ModTime: b.Manifest.CollectedAt,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(f.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// maskManifest gives the manifest the pass every other file had on its way in.
// Its reasons and errors quote the same addresses. It runs before the counts are
// written, so that they include it.
func (b *Builder) maskManifest() error {
	raw, err := json.Marshal(b.Manifest)
	if err != nil {
		return err
	}
	if b.redact {
		raw = b.redactJSON(raw)
	} else {
		raw = b.redactCredentialsOnly(raw)
	}
	var masked Manifest
	if err := json.Unmarshal(raw, &masked); err != nil {
		return fmt.Errorf("masking the manifest: %w", err)
	}
	b.Manifest = masked
	return nil
}

// ---- redaction ----------------------------------------------------------
//
// These run over serialised text, not over typed fields, so a collector that
// grows a new string field is covered without anyone remembering to come back
// here. That is worth more than the precision a typed walk would give.

var (
	// credPattern catches scheme://user:password@ in any string. narc already
	// redacts DSNs where it handles them; this is the backstop for anywhere it
	// doesn't, including error messages, which is where credentials usually
	// escape.
	credPattern = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*)://([^:/@\s]+):([^@/\s]+)@`)

	// ipv4Pattern is deliberately loose; every match is parsed before anything
	// is done with it, so a version string like 1.2.3.4 is handled by the
	// parser rather than by the regexp.
	ipv4Pattern = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

	macPattern = regexp.MustCompile(`\b([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b`)

	// ipv6Pattern is loose on purpose and every match is validated with
	// net.ParseIP, which is what rejects the near-misses: a clock time
	// ("11:54:05") and a MAC both look like this and neither parses. MACs are
	// masked before this runs, so by the time it sees them they are already
	// "xx:xx:xx" and cannot parse either.
	//
	// This matters more than the IPv4 case. A global IPv6 prefix is delegated
	// per subscriber line, so it identifies the *site* far more precisely than
	// a NATted public IPv4 ever does.
	//
	// There is deliberately no trailing \b. An address ending in "::" —
	// "2600:1901:0:9e23::" is a real one seen in narc's own output — ends on a
	// non-word character, so a trailing \b cannot match there. The engine then
	// backtracks to the longest prefix that *does* end on a word character
	// ("2600:1901:0:9e23"), which net.ParseIP rejects as malformed, so the
	// address was left in the file verbatim. Anchoring only the front and
	// letting ParseIP reject the near-misses is both simpler and safe.
	ipv6Pattern = regexp.MustCompile(`\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}`)
)

func (b *Builder) redactJSON(raw []byte) []byte {
	return []byte(b.redactString(string(raw)))
}

func (b *Builder) redactCredentialsOnly(raw []byte) []byte {
	s := credPattern.ReplaceAllStringFunc(string(raw), func(m string) string {
		b.counts.creds++
		g := credPattern.FindStringSubmatch(m)
		return g[1] + "://" + g[2] + ":***@"
	})
	return []byte(s)
}

func (b *Builder) redactString(s string) string {
	s = credPattern.ReplaceAllStringFunc(s, func(m string) string {
		b.counts.creds++
		g := credPattern.FindStringSubmatch(m)
		return g[1] + "://" + g[2] + ":***@"
	})
	// MACs first: masking them to "xx" means the IPv6 pass below can no longer
	// mistake one for an address.
	s = macPattern.ReplaceAllStringFunc(s, func(m string) string {
		b.counts.macs++
		return m[:8] + ":xx:xx:xx" // keep the OUI: the vendor is diagnostic
	})
	s = ipv6Pattern.ReplaceAllStringFunc(s, func(m string) string {
		ip := net.ParseIP(m)
		if ip == nil || ip.To4() != nil {
			return m // not an address, or an IPv4 one the next pass handles
		}
		if keepAddr(ip) {
			if ip[11] != 0xff || ip[12] != 0xfe {
				return m
			}
			// The host half was made from the MAC, and the pass above did not
			// see it there. Same rule: the vendor stays, the device goes.
			b.counts.macs++
			h := strings.Split(ip.String(), ":")
			h[len(h)-2], h[len(h)-1] = "fexx", "xxxx"
			return strings.Join(h, ":")
		}
		b.counts.addrs++
		// Two hextets is enough to tell destinations apart and to recognise a
		// well-known network; the rest is the part that identifies the line.
		h := strings.Split(m, ":")
		return h[0] + ":" + h[1] + ":x"
	})
	s = ipv4Pattern.ReplaceAllStringFunc(s, func(m string) string {
		ip := net.ParseIP(m)
		if ip == nil || keepAddr(ip) {
			return m
		}
		b.counts.addrs++
		p := strings.Split(m, ".")
		return p[0] + "." + p[1] + ".x.x"
	})
	return s
}

// keepAddr decides what survives redaction. Private, loopback, link-local and
// CGNAT space is kept: it is what the fault is actually described in, and it
// says nothing about where the site is. Anything globally routable is masked to
// its first two octets — enough to tell two destinations apart and to recognise
// a well-known network, not enough to identify the site.
// It covers both families: IsPrivate already recognises IPv6 unique-local
// (fc00::/7), and link-local (fe80::/10) and loopback (::1) are handled by the
// same calls.
func keepAddr(ip net.IP) bool {
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	// 100.64.0.0/10, carrier-grade NAT — private in every sense that matters
	// here, and common in industrial routers.
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	// A full-broadcast or all-ones address carries no information to protect.
	if v4 := ip.To4(); v4 != nil && v4.Equal(net.IPv4bcast) {
		return true
	}
	// A subnet mask is not an address. 255.255.255.0 is not private by any test
	// above, so without this it would be masked to "255.255.x.x" — destroying
	// information that identifies nobody. Anything that forms a canonical
	// contiguous mask is kept.
	if v4 := ip.To4(); v4 != nil {
		if ones, bits := net.IPv4Mask(v4[0], v4[1], v4[2], v4[3]).Size(); bits != 0 && ones != 0 {
			return true
		}
	}
	return false
}
