package why

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// pickFamily chooses which address to walk, the way this host's applications
// would, and returns the first address of the other family as alt.
//
// Applications try IPv6 first when the host has a route for it (RFC 6724, and
// every browser's Happy Eyeballs). So that is what narc walks: the path the
// software on this machine is actually using. When there is no IPv6 route, v6
// addresses are not an option for anything here, and alt is left empty rather
// than reported as a broken family.
func pickFamily(addrs []string, routable func(string) bool) (pick, alt string) {
	var v4, v6 string
	for _, a := range addrs {
		ip := net.ParseIP(a)
		switch {
		case ip == nil:
		case ip.To4() != nil:
			if v4 == "" {
				v4 = a
			}
		default:
			if v6 == "" {
				v6 = a
			}
		}
	}
	switch {
	case v6 != "" && v4 != "" && routable(v6):
		if !routable(v4) { // this host has no IPv4, which is no fault over there (F147)
			return v6, ""
		}
		return v6, v4
	case v4 != "":
		return v4, ""
	case v6 != "":
		return v6, ""
	}
	return addrs[0], ""
}

// PreferredAddr picks, from a name's addresses, the one this host's
// applications would try first — the same choice `narc why` walks. `narc path`
// and the console's Path tab use it so all three look at the same path.
func PreferredAddr(addrs []string) string {
	if len(addrs) == 0 {
		return ""
	}
	pick, _ := pickFamily(addrs, routable)
	return pick
}

// routable reports whether this host has a route to ip. A UDP "connect" picks a
// source address and fails with "network is unreachable" when there is no
// route, without sending a packet.
func routable(ip string) bool {
	c, err := net.Dial("udp", net.JoinHostPort(ip, "9"))
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// dnsDetail is the DNS row: the address walked, and a count of the rest by
// family. The full list is in the JSON; inline, a CDN name's sixteen addresses
// were wider than any terminal.
func dnsDetail(pick string, addrs []string) string {
	if len(addrs) <= 1 {
		return pick
	}
	v4, v6 := 0, 0
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil && ip.To4() == nil {
			v6++
		} else {
			v4++
		}
	}
	switch {
	case v4 == 0:
		return fmt.Sprintf("%s (+%d more IPv6)", pick, v6-1)
	case v6 == 0:
		return fmt.Sprintf("%s (+%d more IPv4)", pick, v4-1)
	}
	return fmt.Sprintf("%s (%d IPv6 · %d IPv4)", pick, v6, v4)
}

// reached reports whether the walk got an answer from the target at all: the
// port answered (open, or refused — a refusal is an answer), or, with no port
// named, a ping or any common port did.
func reached(ev evidence, port int) bool {
	if port != 0 {
		return ev.tcpOpen || ev.tcpRefused
	}
	return ev.icmpOK || len(ev.openPorts) > 0
}

// reach is what the other family's address said.
type reach struct {
	answered bool // the port answered (open or refused), or a ping did
	open     bool // the port accepted the connection
	cut      bool // no answer, and it did not get its full wait
}

// reaches asks the same question of the other family's address, as cheaply as
// it can be asked: one connection to the port, or one ping. A ping that is not
// answered is no silence yet: the common ports are tried, as on the first one.
func (w *walk) reaches(ctx context.Context, ip string) reach {
	if w.target.Port != 0 {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		open, refused, _, err := dialTCP(cctx, ip, w.target.Port)
		return reach{answered: open || refused, open: open,
			cut: !open && !refused && (scan.NotSent(err) != nil || expired(ctx))}
	}
	ok, _, _, err := pingOnce(ctx, ip)
	return reachesWithoutPort(ctx, ok, err, func() ([]int, error) { return commonPorts(ctx, ip) })
}

// reachesWithoutPort asks the common ports when the ping got nothing: many
// networks drop only that (F147).
func reachesWithoutPort(ctx context.Context, ok bool, err error, ports func() ([]int, error)) reach {
	if !ok {
		open, portErr := ports()
		ok, err = len(open) > 0, errors.Join(err, portErr)
	}
	return reach{answered: ok, cut: !ok && (err != nil || expired(ctx))}
}

// refusedFamilyNote says that the preferred family refused and the walk
// went on over the other. A refusal costs a client nothing — it moves to the
// next address at once — so this is how a service bound to 127.0.0.1 is
// reached as "localhost" (::1 first) by everything on this machine. narc used
// to stop at the refusal and report "nothing is listening".
func (w *walk) refusedFamilyNote(refusedIP, openIP string) {
	if d := w.report.layer(LayerDNS); d != nil {
		d.Detail = dnsDetail(openIP, w.report.Addresses)
	}
	l := w.report.layer(LayerL4)
	if l == nil || l.Status != OK {
		return
	}
	l.Detail += fmt.Sprintf(" · %s only: %s refused it, and clients move on to %s at once",
		family(openIP), net.JoinHostPort(refusedIP, fmt.Sprint(w.target.Port)), family(openIP))
	w.emit()
}

func family(ip string) string {
	if p := net.ParseIP(ip); p != nil && p.To4() == nil {
		return "IPv6"
	}
	return "IPv4"
}

// familyFinding marks L3 degraded when one family works and the other does
// not. preferredBroken is the case that hurts: the family applications try
// first is the dead one, so every connection waits out a timeout before
// falling back — "everything hangs for ten seconds, then works".
func (w *walk) familyFinding(brokenIP, workingIP string, preferredBroken bool) {
	l := w.report.layer(LayerL3)
	if l == nil || l.Status == Broken {
		return
	}
	what := "the host"
	if w.target.Port != 0 {
		what = portSubject(w.target.Port)
	}
	bad, good := family(brokenIP), family(workingIP)
	var f doctor.Finding
	if preferredBroken {
		// The DNS row named the address narc meant to walk; say which it did.
		if d := w.report.layer(LayerDNS); d != nil {
			d.Detail = dnsDetail(workingIP, w.report.Addresses)
		}
		f = doctor.NewFinding(doctor.Warning, "route",
			fmt.Sprintf("%s is broken to this host: %s at %s never answers; %s works", bad, what, brokenIP, good),
			fmt.Sprintf("fix the %s path (ip -6 route get %s), or stop publishing the AAAA record", bad, brokenIP))
		l.Verdict = fmt.Sprintf("%s works over %s but not over %s, and %s is what applications here try first — "+
			"so they stall for seconds on every connection before falling back. the %s path to %s is the fault.",
			w.target.String(), good, bad, bad, bad, brokenIP)
	} else {
		f = doctor.NewFinding(doctor.Warning, "route",
			fmt.Sprintf("%s to this host is broken: %s at %s never answers", bad, what, brokenIP),
			fmt.Sprintf("this host is fine over %s; %s-only clients cannot reach it at all", good, bad))
		l.Verdict = fmt.Sprintf("%s works over %s, which is what this host uses — but not over %s (%s), "+
			"so %s-only clients cannot reach it.", w.target.String(), good, bad, brokenIP, bad)
	}
	l.Finding = &f
	l.Status = Degraded
	w.emit()
}
