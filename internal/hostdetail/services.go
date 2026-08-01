package hostdetail

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

// wellKnown maps common ports to a service-name guess, used only when nmap is
// unavailable and a banner grab comes back empty.
var wellKnown = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
	80: "http", 110: "pop3", 111: "rpcbind", 143: "imap", 161: "snmp",
	389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps",
	587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
	1433: "ms-sql", 2049: "nfs", 3000: "http-dev", 3306: "mysql",
	3389: "ms-wbt-server", 5000: "http-dev", 5432: "postgresql",
	1883: "mqtt", 5900: "vnc", 6379: "redis", 8000: "http-dev", 8080: "http-alt",
	8443: "https-alt", 8883: "mqtts", 8888: "http-dev", 9090: "http-dev",
	9100: "printer", 9200: "elasticsearch", 9443: "https-alt", 27017: "mongodb",

	// Industrial protocols. Without these a plant network renders its most
	// important devices as anonymous open ports — a cell full of PLCs shows up
	// as "502/tcp" and nothing else, which tells an operator nothing they
	// didn't already know. Naming costs nothing and sends nothing; probing them
	// is a separate, gated decision (ROADMAP.md M7.7).
	//
	// Several are primarily UDP (EtherNet/IP implicit I/O, BACnet, PROFINET).
	// They are listed anyway: narc only reaches this table for a port it found
	// open over TCP, and a TCP listener on one of them is worth naming
	// correctly rather than leaving blank.
	102:   "s7comm",       // Siemens S7 over ISO-TSAP
	502:   "modbus",       // Modbus/TCP
	1911:  "niagara-fox",  // Tridium building automation
	2222:  "ethernet-ip",  // EtherNet/IP implicit I/O
	4840:  "opcua",        // OPC UA binary
	5007:  "melsec",       // Mitsubishi MELSEC / SLMP
	9600:  "omron-fins",   // OMRON FINS
	20000: "dnp3",         // DNP3
	34962: "profinet-rt",  // PROFINET RT
	34963: "profinet-rta", // PROFINET RT alarm
	34964: "profinet-cm",  // PROFINET context manager
	44818: "ethernet-ip",  // EtherNet/IP explicit messaging
	47808: "bacnet",       // BACnet/IP
	5094:  "hart-ip",      // HART-IP
}

// IsOT reports whether a port is an industrial-protocol port narc knows. It
// exists so callers can say "this host looks like plant equipment" without
// hardcoding the list a second time.
func IsOT(port int) bool { return otPorts[port] }

var otPorts = map[int]bool{
	102: true, 502: true, 1911: true, 2222: true, 4840: true, 5007: true,
	5094: true, 9600: true, 20000: true, 34962: true, 34963: true,
	34964: true, 44818: true, 47808: true,
}

// scanServices identifies each port's service, preferring nmap -sV and
// falling back to a passive/minimal-active banner grab if nmap isn't on PATH.
func scanServices(ctx context.Context, ip string, ports []int) ([]Service, bool) {
	if _, err := exec.LookPath("nmap"); err == nil {
		if svcs, err := runNmapVersionScan(ctx, ip, ports); err == nil {
			return svcs, true
		}
	}
	return bannerScan(ctx, ip, ports), false
}

func runNmapVersionScan(ctx context.Context, ip string, ports []int) ([]Service, error) {
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	csv := intsCSV(ports)
	cmd := exec.CommandContext(cctx, "nmap", "-sV", "--version-light", "-Pn", "-T4", "-p", csv, "-oX", "-", ip)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return parseNmapServices(out)
}

// ---- nmap XML -----------------------------------------------------------

type nmapRun struct {
	Hosts []nmapXMLHost `xml:"host"`
}

type nmapXMLHost struct {
	Ports struct {
		Port []nmapXMLPort `xml:"port"`
	} `xml:"ports"`
	OS struct {
		OSMatch []struct {
			Name     string `xml:"name,attr"`
			Accuracy string `xml:"accuracy,attr"`
		} `xml:"osmatch"`
	} `xml:"os"`
}

type nmapXMLPort struct {
	Protocol string `xml:"protocol,attr"`
	PortID   int    `xml:"portid,attr"`
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Name      string `xml:"name,attr"`
		Product   string `xml:"product,attr"`
		Version   string `xml:"version,attr"`
		ExtraInfo string `xml:"extrainfo,attr"`
	} `xml:"service"`
}

func parseNmapServices(out []byte) ([]Service, error) {
	var run nmapRun
	if err := xml.Unmarshal(out, &run); err != nil {
		return nil, err
	}
	var svcs []Service
	for _, h := range run.Hosts {
		for _, p := range h.Ports.Port {
			svcs = append(svcs, Service{
				Port:      p.PortID,
				Proto:     p.Protocol,
				State:     p.State.State,
				Name:      p.Service.Name,
				Product:   p.Service.Product,
				Version:   p.Service.Version,
				ExtraInfo: p.Service.ExtraInfo,
			})
		}
	}
	sort.Slice(svcs, func(i, j int) bool { return svcs[i].Port < svcs[j].Port })
	return svcs, nil
}

func parseNmapOS(out []byte) ([]OSMatch, error) {
	var run nmapRun
	if err := xml.Unmarshal(out, &run); err != nil {
		return nil, err
	}
	var matches []OSMatch
	for _, h := range run.Hosts {
		for _, m := range h.OS.OSMatch {
			acc, _ := strconv.Atoi(m.Accuracy)
			matches = append(matches, OSMatch{Name: m.Name, Accuracy: acc})
		}
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].Accuracy > matches[j].Accuracy })
	return matches, nil
}

// ---- banner-grab fallback -------------------------------------------------

// httpPorts get a minimal HEAD request when a passive read comes back empty —
// most HTTP servers say nothing until spoken to.
var httpPorts = map[int]bool{80: true, 8080: true, 8000: true, 8888: true, 3000: true, 5000: true, 9090: true}

func bannerScan(ctx context.Context, ip string, ports []int) []Service {
	svcs := make([]Service, len(ports))
	var wg sync.WaitGroup
	for i, port := range ports {
		wg.Add(1)
		go func(i, port int) {
			defer wg.Done()
			svcs[i] = grabBanner(ctx, ip, port)
		}(i, port)
	}
	wg.Wait()
	sort.Slice(svcs, func(i, j int) bool { return svcs[i].Port < svcs[j].Port })
	return svcs
}

func grabBanner(ctx context.Context, ip string, port int) Service {
	s := Service{Port: port, Proto: "tcp", Name: wellKnown[port]}
	d := net.Dialer{Timeout: 1500 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		s.State = dialState(ctx, err)
		return s
	}
	defer conn.Close()
	s.State = "open"

	buf := make([]byte, 256)
	_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	n, _ := conn.Read(buf)
	if n == 0 && httpPorts[port] {
		_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\n\r\n"))
		_ = conn.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
		n, _ = conn.Read(buf)
	}
	if n > 0 {
		s.Banner = firstLine(buf[:n])
	}
	if s.Name == "" {
		s.Name = "unknown"
	}
	return s
}

// dialState names why a connect failed, in nmap's vocabulary (⑲).
//
// Every failure used to be reported as "closed", which is a specific claim —
// something answered, and it said no. A firewall that drops the SYN says
// nothing at all, and the difference is the whole diagnosis: "closed" means the
// service isn't running, "filtered" means you can't tell from here, and they
// send you to different places. narc already draws this distinction for ICMP
// (the `no-icmp` flag), so drawing it here is consistency, not new vocabulary.
//
// A refusal is an RST, which is a real answer from a real host: closed. A
// timeout is silence: filtered. Unreachable is the router telling us the host
// or network can't be got to at all, which is neither.
// The distinction between "narc's own budget ran out" and "the port is
// filtered" cannot be drawn from the error alone, and getting that wrong is how
// this function first shipped a bug.
//
// net.Dialer implements its Timeout **as a context deadline**, so a dial that
// times out against a genuinely filtered port returns an error for which
// errors.Is(err, context.DeadlineExceeded) is true — identical to the error
// produced when the *caller's* context expires. Checking the error first
// therefore reported filtered ports as "unknown", and it did so only under load,
// because the dialer's internal deadline and the caller's deadline race and the
// caller's usually loses when the machine is idle.
//
// The ambiguity is resolved by asking the caller's context directly rather than
// by inspecting the error: if ctx is done, the budget was ours. That is the only
// source that actually knows.
func dialState(ctx context.Context, err error) string {
	switch {
	case ctx != nil && ctx.Err() != nil:
		// Our budget, not the far end's silence. Claiming "filtered" here would
		// be a statement about a host from an observation never made.
		return "unknown"
	case errors.Is(err, context.Canceled):
		return "unknown"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "closed"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	}
	// A dial that ran out its own 1500 ms without any reply, while the caller
	// still had budget left: the SYN went unanswered, which is what filtered
	// means.
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "filtered"
	}
	// An RST that arrives as something other than ECONNREFUSED, or an error this
	// list doesn't know. "closed" was the old blanket answer and is still the
	// likeliest, but say so no more confidently than that.
	return "closed"
}

// firstLine reduces a banner read to a single line that is safe to print.
//
// Safe is the operative word: these bytes are whatever the far end chose to
// send, and narc renders them into the user's terminal — inside `narc why`'s
// verdict line, no less. Passed through raw, a host can emit ANSI escapes that
// recolour, reposition or overwrite narc's own output, which hands the thing
// being diagnosed an edit on the diagnosis. Cutting at the first newline stops
// multi-line spoofing; control characters have to go too, and are replaced one
// for one rather than dropped so that something visibly was there.
func firstLine(b []byte) string {
	b = bytes.TrimRight(b, "\x00")
	line := b
	if i := bytes.IndexAny(b, "\r\n"); i >= 0 {
		line = b[:i]
	}
	s := strings.ToValidUTF8(strings.TrimSpace(string(line)), "?")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) { // C0, DEL and C1 — ESC among them
			return '?'
		}
		return r
	}, s)
}

func intsCSV(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}
