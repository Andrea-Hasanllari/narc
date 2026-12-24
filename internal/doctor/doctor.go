// Package doctor is narc's triage entry point: one command, no arguments, that
// answers "what is wrong with this machine and its network, right now?"
//
// The design rule that makes it a problem-solver rather than a printer: a Finding
// cannot exist without a remedy. NewFinding takes the remedy as a required
// argument, so "here's something wrong" and "here's what to do about it" are the
// same object. If a check can't say what to do, it has no business reporting.
//
// The second rule is that false CRITICALs are unforgivable. A tool that cries
// wolf gets uninstalled, so severity is assigned conservatively: CRITICAL means
// something is broken *now* and the remedy will help *now*.
package doctor

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Severity ranks a finding by how much it should interrupt the reader.
type Severity int

const (
	// Info: something changed, or narc couldn't look. Not broken.
	Info Severity = iota
	// Warning: degraded, or will break soon. Act today, not this second.
	Warning
	// Critical: broken now, and the remedy applies now.
	Critical
)

func (s Severity) String() string {
	switch s {
	case Critical:
		return "CRITICAL"
	case Warning:
		return "WARNING"
	default:
		return "INFO"
	}
}

// MarshalJSON renders the severity as its name, so --json is readable and stable
// even if the numeric order changes.
func (s Severity) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strings.ToLower(s.String()) + `"`), nil
}

// Finding is one thing that's wrong, and what to do about it.
type Finding struct {
	Severity Severity `json:"severity"`
	Area     string   `json:"area"`  // sockets | route | dns | tls | database | narc
	Title    string   `json:"title"` // what's wrong, one line
	Detail   string   `json:"detail,omitempty"`
	Remedy   string   `json:"remedy"` // what to do — never empty, by construction
}

// NewFinding builds a Finding. remedy is a required parameter rather than a
// settable field on purpose: see the package comment.
func NewFinding(sev Severity, area, title, remedy string) Finding {
	return Finding{Severity: sev, Area: area, Title: title, Remedy: remedy}
}

// WithDetail attaches supporting context to a finding.
func (f Finding) WithDetail(format string, args ...any) Finding {
	f.Detail = fmt.Sprintf(format, args...)
	return f
}

// Report is one triage run.
type Report struct {
	Host      string        `json:"host,omitempty"`
	Iface     string        `json:"iface,omitempty"`
	Subnet    string        `json:"subnet,omitempty"`
	Gateway   string        `json:"gateway,omitempty"`
	Resolvers []string      `json:"resolvers"`
	StartedAt time.Time     `json:"started_at"`
	Elapsed   time.Duration `json:"elapsed_ns"`
	Findings  []Finding     `json:"findings"`
	// OK lists the checks that passed, so a clean run says something rather than
	// nothing — "narc looked at these and they're fine" is the reassurance a
	// person on an incident call actually needs.
	OK []string `json:"ok"`
	// Skipped explains checks narc could not run, so absence never reads as health.
	Skipped []string `json:"skipped"`

	// LoginRefused is the finding that says the database refused $NARC_DSN's user
	// or password. A caller that runs the checks again and again passes it back
	// in Options: a wrong password tried every 30 seconds is how an account gets
	// locked, by the tool that came to help (F73).
	LoginRefused *Finding `json:"-"`

	mu sync.Mutex

	web *sharedWeb // the portal/clock request, made once per run

	online       bool  // an address on the internet answered
	dnsReported  bool  // the DNS check has a finding about the servers
	deadResolver bool  // at least one DNS server gave no answer
	noLookup     error // the DNS servers answered, and not with an address for the portal check's name
}

// Options tunes a triage run.
type Options struct {
	Timeout time.Duration // whole-run budget
	DSN     string        // if set, include database health (from $NARC_DSN)

	// LoginRefused is an earlier run's Report.LoginRefused. While it is set,
	// the run repeats that finding and does not log in again.
	LoginRefused *Finding
}

// DefaultOptions returns field-sane defaults.
func DefaultOptions() Options {
	return Options{Timeout: 15 * time.Second}
}

func (r *Report) add(f ...Finding) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Findings = append(r.Findings, f...)
}

func (r *Report) ok(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.OK = append(r.OK, fmt.Sprintf(format, args...))
}

func (r *Report) skip(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Skipped = append(r.Skipped, fmt.Sprintf(format, args...))
}

// Worst returns the highest severity present, and whether there was anything.
func (r *Report) Worst() (Severity, bool) {
	worst, any := Info, false
	for _, f := range r.Findings {
		if !any || f.Severity > worst {
			worst, any = f.Severity, true
		}
	}
	return worst, any
}

// ExitCode maps a report to a shell exit status: 0 clean, 1 warnings, 2 critical.
// This is what makes `narc doctor` usable from cron and CI, which is a second
// audience for free.
func (r *Report) ExitCode() int {
	worst, any := r.Worst()
	if !any {
		return 0
	}
	switch worst {
	case Critical:
		return 2
	case Warning:
		return 1
	default:
		return 0
	}
}

// check is one diagnostic. Each appends to the report and must never panic on a
// hostile environment — a triage tool that crashes during an incident is worse
// than no triage tool.
type check struct {
	name string
	run  func(context.Context, *Report, Options)
}

// Run executes every check concurrently under one deadline and returns the
// ranked report. Checks are independent by construction so that one slow probe
// (a dead DNS server, an unreachable gateway) can't delay the rest.
func Run(ctx context.Context, opts Options) *Report {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultOptions().Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	// Findings starts non-nil so a clean run marshals as "findings": [] rather
	// than null — the `jq '.findings[]'` example in docs/doctor.md errors on null, and
	// `narc subnet --json` already makes the same promise.
	r := &Report{StartedAt: time.Now(), Findings: []Finding{}}
	r.Host = hostname()
	locateNetwork(r) // fills Iface/Subnet/Gateway/Resolvers for the checks below

	// The order the passed checks are listed in: up the stack, from the wire
	// to this host's own services, and narc's capabilities last. They run
	// concurrently; each writes into its own part, and the parts are joined
	// in this order, so two runs read the same way and "is the gateway fine"
	// is always in the same place. The ✓ lines used to come out in the order
	// the checks happened to finish, reshuffled on every run.
	checks := []check{
		{"link", checkLink},
		{"wifi", checkWiFi},
		{"conflicts", checkConflicts},
		{"gateway", checkGateway},
		{"routes", checkRoutes},
		{"dns", checkDNS},
		{"captive portal", checkPortal},
		{"clock", checkClock},
		{"tcp counters", checkTCPCounters},
		{"conntrack", checkConntrack},
		{"sockets", checkSockets},
		{"tls", checkLocalTLS},
		{"database", checkDatabase},
		{"capabilities", checkCapabilities},
	}

	r.web = &sharedWeb{}
	parts := make([]*Report, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		part := &Report{Host: r.Host, Iface: r.Iface, Subnet: r.Subnet, Gateway: r.Gateway,
			Resolvers: r.Resolvers, StartedAt: r.StartedAt, web: r.web}
		parts[i] = part
		wg.Add(1)
		go func(c check) {
			defer wg.Done()
			defer func() {
				// A check that panics reports itself rather than taking the
				// process down mid-incident.
				if p := recover(); p != nil {
					part.add(NewFinding(Info, "narc",
						fmt.Sprintf("the %s check failed internally", c.name),
						"please report this: https://github.com/Andrea-Hasanllari/narc/issues",
					).WithDetail("panic: %v", p))
				}
			}()
			c.run(ctx, part, opts)
		}(c)
	}
	wg.Wait()
	for _, p := range parts {
		r.merge(p)
	}
	judgeLookup(r)

	r.Elapsed = time.Since(r.StartedAt)
	sortFindings(r.Findings)
	return r
}

// merge takes over what one check found, and what the others need to know of it.
func (r *Report) merge(p *Report) {
	r.Findings = append(r.Findings, p.Findings...)
	r.OK = append(r.OK, p.OK...)
	r.Skipped = append(r.Skipped, p.Skipped...)
	if p.LoginRefused != nil {
		r.LoginRefused = p.LoginRefused
	}
	r.online = r.online || p.online
	r.dnsReported = r.dnsReported || p.dnsReported
	r.deadResolver = r.deadResolver || p.deadResolver
	if p.noLookup != nil {
		r.noLookup = p.noLookup
	}
}

// sortFindings ranks worst-first, then groups by area so related problems read
// together, then alphabetically for a stable order across runs.
func sortFindings(f []Finding) {
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].Severity != f[j].Severity {
			return f[i].Severity > f[j].Severity
		}
		if f[i].Area != f[j].Area {
			return f[i].Area < f[j].Area
		}
		return f[i].Title < f[j].Title
	})
}
