// Package why implements `narc why <target>`: a layer-walking root-cause answer
// for one destination.
//
// Every other narc command shows you a layer. This one walks all of them in
// dependency order — name → route → port → TLS → application → dependency, plus
// what *this* host is doing to that peer — and ends in a single sentence naming
// the layer that broke.
//
// That sentence is the product. The slow part of an incident is not running
// tools, it is deciding which layer to blame; most of the work is eliminating
// the layers that turn out to be fine. "the network is fine, the database is
// blocked" ends an argument that otherwise costs an hour.
//
// Two rules carried over from doctor, for the same reasons:
//
//   - A Finding cannot exist without a remedy. Layers reuse doctor.Finding, so
//     "this is broken" and "here is what to do" stay the same object.
//   - Unknown is never broken. If narc could not send ICMP, an unanswered ping
//     is Skipped, never "host down". A false verdict here is worse than in
//     doctor, because this command's whole claim is that it names the culprit.
package why

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/doctor"
)

// Status is one layer's standing in the walk.
type Status int

const (
	// OK: this layer works.
	OK Status = iota
	// NA: this layer doesn't apply — the port isn't TLS, the target is a literal
	// address so there's nothing to resolve.
	NA
	// Skipped: narc could not look. Distinct from OK on purpose; absence must
	// never read as health.
	Skipped
	// Unreached: an earlier layer broke, so this one was never probed. Also
	// distinct from OK, and for the same reason.
	Unreached
	// Degraded: works now, but something here will break soon.
	Degraded
	// Broken: this layer is the problem.
	Broken
)

func (s Status) String() string {
	switch s {
	case NA:
		return "n/a"
	case Skipped:
		return "skipped"
	case Unreached:
		return "unreached"
	case Degraded:
		return "degraded"
	case Broken:
		return "broken"
	default:
		return "ok"
	}
}

// MarshalJSON renders the status as its name so --json stays readable and stable
// if the numeric order ever changes.
func (s Status) MarshalJSON() ([]byte, error) { return []byte(`"` + s.String() + `"`), nil }

// Layer names, in walk order. They double as the row labels.
const (
	LayerDNS = "DNS"
	LayerL3  = "L3"
	LayerL4  = "L4"
	LayerTLS = "TLS"
	LayerApp = "APP"
	LayerDep = "DEP"
	// LayerSelf is this host's own socket state toward the target. It is the
	// cross-layer correlation nothing else does in one command: "the far end is
	// healthy, you have 400 CLOSE_WAIT to it" is a different incident from
	// anything the rows above can express.
	LayerSelf = "SELF"
)

// Layer is one rung of the walk.
type Layer struct {
	Name    string           `json:"name"`
	Subject string           `json:"subject,omitempty"` // what was probed: "tcp/5432", "route via 192.168.1.1"
	Status  Status           `json:"status"`
	Detail  string           `json:"detail,omitempty"` // the measurement: "0.8ms, 0% loss"
	Finding *doctor.Finding  `json:"finding,omitempty"`
	Extra   []doctor.Finding `json:"extra"` // non-culprit findings on a working layer
	// Verdict is the sentence this layer contributes when it turns out to be the
	// culprit. It is written where the diagnosis is made, because that is the
	// only place that knows *which* failure of this layer happened — "nothing is
	// listening" and "a firewall is dropping it" are both L4, and telling a user
	// the wrong one sends them to the wrong team.
	Verdict string `json:"verdict,omitempty"`

	ownFault bool // SELF only: this host leaks, whatever the target does
}

// Report is one `narc why` run.
type Report struct {
	Target string `json:"target"`
	Host   string `json:"host"`         // as typed
	IP     string `json:"ip,omitempty"` // the address the walk used
	// Addresses is everything the name resolved to, in resolver order. The
	// DNS row shows a count; a dual-stacked CDN name has a dozen of them.
	Addresses []string `json:"addresses"`
	Port      int      `json:"port,omitempty"` // 0 = no port named
	// WalkedPort is the port TLS, APP and DEP speak for when none was named:
	// 443 or 80, whichever the scan found open (443 first). Absent when a port
	// was named, or when neither was open and the walk stopped at L4.
	WalkedPort int           `json:"walked_port,omitempty"`
	StartedAt  time.Time     `json:"started_at"`
	Elapsed    time.Duration `json:"elapsed_ns"`
	Layers     []Layer       `json:"layers"`
	// Culprit is the layer that broke, or "" when nothing did. Deliberately not
	// omitempty: a report consumed by a script must not change shape depending on
	// the answer, so `jq -r .culprit` always has a key to read.
	Culprit string `json:"culprit"`
	// Verdict is the sentence. It is the reason this command exists.
	Verdict string `json:"verdict"`
	// HTTP is the timed request, when the port speaks HTTP. Absent otherwise.
	HTTP *HTTP `json:"http,omitempty"`
	// LoginRefused is the finding that says the database refused the DSN's user
	// or password. A caller that walks again and again passes it back in Options,
	// as doctor's does: repeating a wrong password locks accounts (F77).
	LoginRefused *doctor.Finding `json:"-"`

	// ranOut is set when --timeout ended the walk before it had an answer.
	ranOut bool
	// failed is set when narc itself broke during the walk.
	failed bool
}

// Options tunes a walk.
type Options struct {
	Timeout time.Duration // whole-run budget
	DSN     string        // dependency health, when the target is that database
	// LoginRefused is an earlier walk's Report.LoginRefused. While it is set the
	// DEP layer repeats that finding and does not log in again.
	LoginRefused *doctor.Finding
	NoSelf       bool // skip the local socket correlation
	NoPath       bool // skip the path-MTU probe and the hop walk
	// Deep also asks nmap for a product and version string. narc identifies the
	// service itself in about a round trip; nmap takes seconds and adds only
	// detail, so it is opt-in and never decides the verdict.
	Deep bool
	// Progress, when set, is called as the walk advances: each time a layer
	// starts and each time one is decided. It is how a terminal shows the walk
	// as it happens rather than ten seconds of nothing (F22). It is called from
	// the walk's own goroutine, with a copy it may keep.
	Progress func(Progress)
}

// Progress is the walk so far.
type Progress struct {
	Target string
	IP     string
	Layers []Layer // decided so far, in walk order (SELF arrives last)
	Active string  // the layer being probed now, or "" when the walk is done
}

// DefaultOptions returns field-sane defaults. Ten seconds is a ceiling for a
// target that is timing out at every layer, not what a walk costs: against
// something reachable it finishes in about a second.
func DefaultOptions() Options {
	return Options{Timeout: 10 * time.Second}
}

// Target is a parsed destination.
type Target struct {
	Host   string // name or literal address, as typed
	Port   int    // 0 when none was given
	IsAddr bool   // Host is already a literal IP, so there is nothing to resolve
	// Path is the request path of a pasted URL ("/health?full=1"), for the
	// HTTP row. Empty means "/".
	Path string
}

// ParseTarget accepts "host", "host:port", "1.2.3.4", "[::1]:443".
//
// A bare host is deliberately allowed: "why can't I reach this box at all" is a
// real question, and answering it doesn't need a port. The walk then says which
// of the common ports are open, which is usually the next thing you'd have
// asked anyway, and walks TLS and APP on 443 (or 80) when one of those is.
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, fmt.Errorf("empty target")
	}
	// Strip a scheme so `narc why https://host` does something sensible rather
	// than treating "https" as the hostname.
	var reqPath string
	// With an "@" there may be a password in what was typed, and then no error
	// may quote it.
	quoted := fmt.Sprintf(" in %q", s)
	if strings.Contains(s, "@") {
		quoted = ""
	}
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s, reqPath = s[:i], s[i:]
			reqPath, _, _ = strings.Cut(reqPath, "#") // a fragment never leaves the browser
			if strings.HasPrefix(reqPath, "?") {
				reqPath = "/" + reqPath
			}
		}
		if l := strings.ToLower(scheme); l != "http" && l != "https" {
			if strings.Contains(reqPath, "@") && !strings.Contains(s, "@") {
				// "user:pa/ss@host": cut at the slash, "user" would be the host.
				return Target{}, fmt.Errorf("can't tell the password from the host in this URL — leave them out: %s://<host>", scheme)
			}
			reqPath = "" // a database name or the like, not something to GET
		}
		s = withoutUser(s)
		if _, _, err := net.SplitHostPort(s); err != nil {
			// No port in the URL: the scheme's own. Trimming the brackets
			// first keeps https://[::1] from becoming "[[::1]]:443".
			if p, known := schemePorts[strings.ToLower(scheme)]; known {
				s = net.JoinHostPort(strings.Trim(s, "[]"), strconv.Itoa(p))
			}
		}
	}

	s = withoutUser(s)

	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		// No port, or an unbracketed IPv6 literal — both land here.
		host = strings.Trim(s, "[]")
		if ip := net.ParseIP(host); ip != nil {
			return Target{Host: host, IsAddr: true}, nil
		}
		if strings.ContainsAny(host, " /\\") {
			if quoted == "" {
				return Target{}, fmt.Errorf("that doesn't look like a host or host:port")
			}
			return Target{}, fmt.Errorf("%q doesn't look like a host or host:port", s)
		}
		return Target{Host: host}, nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		if quoted == "" {
			return Target{}, fmt.Errorf("the port is not a number from 1 to 65535")
		}
		return Target{}, fmt.Errorf("invalid port %q%s", portStr, quoted)
	}
	t := Target{Host: host, Port: port, Path: reqPath}
	t.IsAddr = net.ParseIP(host) != nil
	return t, nil
}

// withoutUser drops "user:password@". Which layer broke doesn't depend on who
// logs in, and the target is printed, stored and handed to other commands. The
// last "@" ends it: a password can hold one too.
func withoutUser(s string) string {
	return s[strings.LastIndex(s, "@")+1:]
}

// schemePorts lets a pasted URL work without the user editing it into host:port.
var schemePorts = map[string]int{
	"http": 80, "https": 443, "postgres": 5432, "postgresql": 5432,
	"mysql": 3306, "redis": 6379, "mssql": 1433, "sqlserver": 1433,
	"ssh": 22, "ftp": 21, "smtp": 25, "imaps": 993, "ldap": 389, "ldaps": 636,
}

// String renders the target the way it will be printed back.
func (t Target) String() string {
	if t.Port == 0 {
		return t.Host
	}
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

// Run walks the layers and returns the verdict.
func Run(ctx context.Context, t Target, opts Options) *Report {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultOptions().Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	r := &Report{
		Target:    t.String(),
		Host:      t.Host,
		Port:      t.Port,
		StartedAt: time.Now(),
	}

	w := &walk{report: r, target: t, opts: opts, port: t.Port}
	w.runSafely(ctx)

	r.Elapsed = time.Since(r.StartedAt)
	r.Culprit, r.Verdict = verdict(r)
	return r
}

// runSafely turns a panic into a layer that was not checked. What the walk had
// found by then stands.
func (w *walk) runSafely(ctx context.Context) {
	defer func() {
		if p := recover(); p != nil {
			w.report.failed = true
			for _, name := range []string{LayerDNS, LayerL3, LayerL4, LayerTLS, LayerApp, LayerDep} {
				if w.report.layer(name) == nil {
					w.add(Layer{Name: name, Subject: "—", Status: Skipped, Detail: fmt.Sprintf("narc failed internally: %v", p)})
					break
				}
			}
			w.unreachedFrom(LayerDNS)
			// SELF was added on the way out, and is listed last.
			ls := w.report.Layers
			if i := slices.IndexFunc(ls, func(l Layer) bool { return l.Name == LayerSelf }); i >= 0 {
				self := ls[i]
				w.report.Layers = append(slices.Delete(ls, i, i+1), self)
			}
		}
	}()
	w.run(ctx)
}

// exitUnknown is cmd.ExitFailed: narc could not do the job.
const exitUnknown = 69

// ExitCode maps a report to a shell status: 0 healthy, 1 degraded, 2 broken,
// 69 not determined — the same contract as `narc doctor`, so both are usable
// from cron and CI.
func (r *Report) ExitCode() int {
	code := 0
	for _, l := range r.Layers {
		switch l.Status {
		case Broken:
			return 2
		case Degraded:
			code = 1
		}
	}
	if code == 0 && r.undecided() {
		return exitUnknown
	}
	return code
}

// undecided is true when narc never found out whether the target can be
// reached, or ran out of time before the end. Nothing broken was seen then,
// and nothing healthy either (F117).
func (r *Report) undecided() bool {
	for _, name := range []string{LayerDNS, LayerL3, LayerL4} {
		if l := r.layer(name); l != nil && l.Status == Skipped {
			return true
		}
	}
	return r.ranOut || r.failed
}

// layer returns the named layer, or nil.
func (r *Report) layer(name string) *Layer {
	for i := range r.Layers {
		if r.Layers[i].Name == name {
			return &r.Layers[i]
		}
	}
	return nil
}

// verdict picks the culprit and writes the sentence.
//
// The first broken layer in walk order wins, because every later layer depends
// on the ones before it: if the route is down, the port being unreachable is a
// symptom, not a second problem. SELF is judged last and separately — it is not
// downstream of anything, it is this host's own contribution.
func verdict(r *Report) (culprit, sentence string) {
	order := []string{LayerDNS, LayerL3, LayerL4, LayerTLS, LayerApp, LayerDep}
	for _, name := range order {
		l := r.layer(name)
		if l == nil || l.Status != Broken {
			continue
		}
		return l.Name, l.verdictLine(r.Target)
	}
	if l := r.layer(LayerSelf); l != nil && l.Status == Broken {
		if !l.ownFault {
			return l.Name, l.verdictLine(r.Target)
		}
		return l.Name, r.farEnd() + l.verdictLine(r.Target)
	}

	// Nothing is broken. Say what narc actually established rather than a bare
	// "ok" — on an incident call, ruling layers out *is* the useful output.
	var degraded []string
	for _, l := range r.Layers {
		if l.Status == Degraded {
			degraded = append(degraded, l.Name)
		}
	}
	// A degraded layer that wrote its own sentence knows more than the generic
	// one: "works over IPv4, stalls over IPv6" beats "L3 needs attention".
	for _, l := range r.Layers {
		if l.Status == Degraded && l.Verdict != "" {
			return "", l.Verdict + r.andNotChecked()
		}
	}
	if len(degraded) > 0 {
		if missing := r.andNotChecked(); missing != "" {
			return "", needAttention(degraded) + "." + missing
		}
		return "", fmt.Sprintf("nothing between here and %s is down, but %s.", r.Target, needAttention(degraded))
	}
	if r.undecided() {
		for _, l := range r.Layers {
			if l.Status == Skipped && l.Verdict != "" {
				return "", l.Verdict
			}
		}
		why := "nothing here is a sign of a fault, or of health"
		if r.failed {
			why = "narc failed internally, so please report this: https://github.com/Andrea-Hasanllari/narc/issues"
		} else if r.ranOut {
			why = "its time ran out, so raise --timeout"
		}
		return "", fmt.Sprintf("narc can't tell whether %s works: it could not check %s. %s.",
			r.Target, strings.Join(unreachableLayers(r), ", "), why)
	}
	if unknown := unreachableLayers(r); len(unknown) > 0 {
		return "", fmt.Sprintf("everything narc could check between here and %s is healthy — but it could not check %s.",
			r.Target, strings.Join(unknown, ", "))
	}
	return "", fmt.Sprintf("everything narc can see between here and %s is healthy.", r.Target)
}

func needAttention(layers []string) string {
	verb := " needs attention"
	if len(layers) > 1 {
		verb = " need attention"
	}
	return strings.Join(layers, " and ") + verb
}

// farEnd is what may be said about the target when this host is the culprit. It
// was "healthy" without a look at the layers, also for a service that had
// answered nothing (F156).
func (r *Report) farEnd() string {
	var odd, unknown []string
	for _, l := range r.Layers {
		switch {
		case l.Name == LayerSelf, l.Name == LayerDNS && l.Status == Degraded: // a slow resolver is this side's
		case l.Status == Degraded:
			odd = append(odd, l.Name)
		case l.Status == Skipped:
			unknown = append(unknown, l.Name)
		}
	}
	switch {
	case len(odd) > 0:
		return needAttention(odd) + " at the far end, and "
	case len(unknown) > 0:
		return "nothing at the far end is seen to be broken, though narc could not check " + strings.Join(unknown, ", ") + ". "
	}
	if app := r.layer(LayerApp); app == nil || app.Status != OK {
		return "nothing at the far end is seen to be broken, though narc did not look at the service itself. "
	}
	return "the far end is healthy. "
}

// andNotChecked is the sentence that goes after a warning when the walk did not
// get to the end. The warning was all that was said, and a port that a firewall
// drops read as "nothing is down" (F148).
func (r *Report) andNotChecked() string {
	missing := unreachableLayers(r)
	if !r.undecided() || len(missing) == 0 {
		return ""
	}
	s := fmt.Sprintf(" narc could not check %s, so there may be more", strings.Join(missing, ", "))
	if r.ranOut {
		s += ": its time ran out, raise --timeout"
	}
	return s + "."
}

func unreachableLayers(r *Report) []string {
	var out []string
	for _, l := range r.Layers {
		if l.Status == Skipped {
			out = append(out, l.Name)
		}
	}
	return out
}

// verdictLine is the one sentence a broken layer contributes. Each names the
// layer *and* rules out the ones the reader was probably about to blame,
// because "is it the network?" is the question that costs the most time.
func (l Layer) verdictLine(target string) string {
	if l.Verdict != "" {
		return l.Verdict
	}
	switch l.Name {
	case LayerDNS:
		return fmt.Sprintf("%s doesn't resolve. this is DNS — the service may be perfectly fine.", target)
	case LayerL3:
		return fmt.Sprintf("%s isn't reachable at all. this is the network, not the service.", target)
	case LayerL4:
		return fmt.Sprintf("the host is up but %s isn't accepting connections. this is the service or a firewall, not the network.", target)
	case LayerTLS:
		return fmt.Sprintf("the network and the port are fine. TLS is what's broken on %s.", target)
	case LayerApp:
		return fmt.Sprintf("%s is open but nothing is answering on it. the listener is wedged, not the network.", target)
	case LayerDep:
		return fmt.Sprintf("the network is fine, and %s is accepting connections. the database itself is the problem.", target)
	case LayerSelf:
		return fmt.Sprintf("the problem with %s is on this host.", target)
	default:
		return fmt.Sprintf("%s is where it breaks.", l.Name)
	}
}

// Answer is what a repeated walk compares to decide whether anything changed:
// the exit code, the culprit, and each layer's status. Measurements are left
// out on purpose — a latency or a socket count differs on every run, and a
// watch that reported those would report all the time.
func (r *Report) Answer() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d|%s", r.ExitCode(), r.Culprit)
	for _, l := range r.Layers {
		fmt.Fprintf(&b, "|%s=%s", l.Name, l.Status)
	}
	return b.String()
}

// Summary is the answer in a few words: "healthy", "degraded at TLS",
// "broken at L4", "not determined".
func (r *Report) Summary() string {
	switch r.ExitCode() {
	case 0:
		return "healthy"
	case 1:
		for _, l := range r.Layers {
			if l.Status == Degraded {
				return "degraded at " + l.Name
			}
		}
		return "degraded"
	case exitUnknown:
		return "not determined"
	default:
		if r.Culprit != "" {
			return "broken at " + r.Culprit
		}
		return "broken"
	}
}
