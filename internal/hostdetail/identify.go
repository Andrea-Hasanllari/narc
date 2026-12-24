package hostdetail

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"strings"
	"time"
)

// Native service identification.
//
// narc used to answer "what is on this port" by running `nmap -sV` and waiting.
// That took six seconds against loopback and twelve against the internet, which
// was longer than `narc why` allows itself in total — so on a real target the
// APP row said narc could not tell what was answering on an HTTPS port it had
// just completed a handshake with.
//
// Almost every service worth naming gives itself away inside one round trip:
//
//   - some speak first (SSH, SMTP, FTP, MySQL, POP3, IMAP, VNC) and a read is
//     enough;
//   - TLS ports name their protocol in ALPN during the handshake narc already
//     does for the certificate;
//   - the rest answer one well-formed, harmless question: an HTTP HEAD, a
//     Postgres SSLRequest, a Redis PING.
//
// The rule that bounds all of it: an industrial port is only ever listened to.
// narc does not send a byte of payload to a PLC to find out what it is — see
// IsOT, and scan.OTPorts for why. nmap, which this replaces on the default
// path, had no such rule.

const (
	// passiveWait is how long to listen for a greeting before concluding the
	// service is waiting for the client. Greetings arrive with the handshake's
	// ACK or just behind it, so this is generous on a LAN and still short enough
	// that a silent service does not cost a noticeable pause.
	passiveWait = 250 * time.Millisecond
	// nudgeWait bounds one answer to one question narc asked.
	nudgeWait = 1200 * time.Millisecond
)

// clientFirst names the question to ask a port whose protocol waits for the
// client. Anything not listed is listened to first.
var clientFirst = map[int]string{
	80: "http", 591: "http", 3000: "http", 5000: "http", 8000: "http", 8008: "http",
	8080: "http", 8081: "http", 8888: "http", 9090: "http", 9200: "http",
	443: "http", 8443: "http", 9443: "http", // reached only when TLS did not answer
	5432: "postgres", 6432: "postgres",
	6379: "redis",
}

// ClientFirst reports whether narc knows what to ask on this port, so that
// silence there is no answer to a proper question.
func ClientFirst(port int) bool { return clientFirst[port] != "" }

// PlainHTTP reports whether the port is one that serves HTTP by custom.
func PlainHTTP(port int) bool { return clientFirst[port] == "http" }

// identify names what is listening on one port. cert is the certificate the TLS
// probe got from that port, or nil if it is not TLS.
func identify(ctx context.Context, ip string, port int, o Options, cert *Cert) (s Service) {
	s = Service{Port: port, Proto: "tcp", Name: wellKnown[port], Source: "port"}
	defer func() {
		if s.Name == "" {
			s.Name = "unknown"
		}
	}()

	if cert != nil {
		identifyTLS(ctx, ip, port, o, cert, &s)
		return s
	}

	conn, err := dialPort(ctx, ip, port, o.timeout())
	if err != nil {
		s.State = dialState(ctx, err)
		return s
	}
	defer conn.Close()
	s.State = "open"

	if IsOT(port) {
		// Listen, never speak.
		if b := readSome(conn, passiveWait); len(b) > 0 {
			s.Banner, s.Source = firstLine(b), "native"
		}
		return s
	}

	switch clientFirst[port] {
	case "http":
		if askHTTP(conn, hostHeader(o, ip, port), nudgeWaitFor(o), false, &s) {
			return s
		}
	case "postgres":
		if askPostgres(conn, &s) {
			return s
		}
	case "redis":
		if askRedis(conn, &s) {
			return s
		}
	default:
		if b := readSome(conn, passiveWait); len(b) > 0 {
			classifyGreeting(b, port, &s)
			return s
		}
		// Silent, so it is waiting for us. HTTP is by far the likeliest thing on
		// a port narc has no name for, and a HEAD is the most ignorable question
		// there is.
		if askHTTP(conn, hostHeader(o, ip, port), nudgeWait, false, &s) {
			return s
		}
		// A database moved off its usual port (a forwarded 55432, pgbouncer on
		// something odd) is the case the port table cannot help with. That
		// connection has had an HTTP request written to it, so ask on a new one.
		if c2, err := dialPort(ctx, ip, port, o.timeout()); err == nil {
			askPostgres(c2, &s)
			c2.Close()
		}
	}
	return s
}

// identifyTLS names a port that completed a TLS handshake. ALPN usually settles
// it without another packet; the HEAD that follows is for the server's name and
// for the status line, which is what tells a healthy site from a proxy whose
// upstream is down.
func identifyTLS(ctx context.Context, ip string, port int, o Options, cert *Cert, s *Service) {
	s.State, s.Source = "open", "native"
	httpish := cert.ALPN == "h2" || cert.ALPN == "http/1.1"
	if httpish {
		s.Name = "https"
	}
	if IsOT(port) {
		return
	}
	// Only HTTP is asked over TLS. Guessing further would mean writing protocol
	// payloads at encrypted ports narc knows nothing about.
	if !httpish && clientFirst[port] != "http" && s.Name != "" {
		return
	}

	cfg := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}
	if cert.SNI {
		cfg.ServerName = cert.ServerName
	}
	dctx, cancel := context.WithTimeout(ctx, o.timeout())
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
	conn, err := d.DialContext(dctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return
	}
	defer conn.Close()
	askHTTP(conn, hostHeader(o, ip, port), nudgeWaitFor(o), true, s)
	if s.Name == "" {
		s.Name = "tls"
	}
}

func dialPort(ctx context.Context, ip string, port int, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
}

// nudgeWaitFor lets a caller that set a longer per-port timeout wait that long
// for an answer on a port narc expects to answer.
func nudgeWaitFor(o Options) time.Duration {
	if t := o.timeout(); t > nudgeWait {
		return t
	}
	return nudgeWait
}

// hostHeader is what an HTTP client reaching this service would send: the name
// the user typed when there is one, since a server hosting several sites
// answers for the wrong one — or with an error — when asked by address.
func hostHeader(o Options, ip string, port int) string {
	host := o.ServerName
	if host == "" {
		host = ip
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port == 80 || port == 443 {
		return host
	}
	return host + ":" + strconv.Itoa(port)
}

// readSome returns whatever arrives within wait, which may be nothing.
func readSome(conn net.Conn, wait time.Duration) []byte {
	buf := make([]byte, 512)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	n, _ := conn.Read(buf)
	return buf[:n]
}

// classifyGreeting names a service from what it said unprompted.
func classifyGreeting(b []byte, port int, s *Service) {
	s.Source = "native"
	line := firstLine(b)
	s.Banner = line

	switch {
	case strings.HasPrefix(line, "SSH-"):
		s.Name = "ssh"
		// SSH-2.0-OpenSSH_9.6p1 Debian-3 → OpenSSH / 9.6p1
		if _, soft, ok := cutN(line, "-", 2); ok {
			soft, _, _ = strings.Cut(soft, " ")
			s.Product, s.Version, _ = strings.Cut(soft, "_")
		}

	case len(b) > 5 && b[3] == 0 && b[4] == 0x0a:
		// MySQL protocol 10 handshake: 3-byte length, sequence 0, 0x0a, then the
		// server version as a C string.
		s.Name = "mysql"
		ver := cString(b[5:])
		s.Product = "MySQL"
		if strings.Contains(strings.ToLower(ver), "mariadb") {
			s.Product = "MariaDB"
		}
		s.Version = sanitize(ver)
		s.Banner = s.Product + " " + s.Version

	case len(b) > 7 && b[3] == 0 && b[4] == 0xff:
		// MySQL refusing this client by address, before any handshake. Still a
		// MySQL server, and its reason is the useful part.
		s.Name, s.Product = "mysql", "MySQL"
		s.Banner = sanitize(string(b[7:]))

	case strings.HasPrefix(line, "220"):
		up := strings.ToUpper(line)
		switch {
		case strings.Contains(up, "FTP") || port == 21:
			s.Name = "ftp"
		case strings.Contains(up, "SMTP") || port == 25 || port == 465 || port == 587 || port == 2525:
			s.Name = "smtp"
		}

	case strings.HasPrefix(line, "+OK"):
		s.Name = "pop3"
	case strings.HasPrefix(line, "* OK"):
		s.Name = "imap"
	case strings.HasPrefix(line, "RFB "):
		s.Name = "vnc"
		s.Version = strings.TrimPrefix(line, "RFB ")
	case strings.HasPrefix(line, "HTTP/"):
		parseHTTP(b, false, s)
	}
}

// askHTTP sends one HEAD and reports whether an HTTP server answered it.
func askHTTP(conn net.Conn, host string, wait time.Duration, overTLS bool, s *Service) bool {
	req := "HEAD / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: narc\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	_ = conn.SetWriteDeadline(time.Now().Add(wait))
	if _, err := conn.Write([]byte(req)); err != nil {
		return false
	}
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	var got []byte
	buf := make([]byte, 2048)
	for len(got) < 8192 {
		n, err := conn.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil || bytes.Contains(got, []byte("\r\n\r\n")) {
			break
		}
	}
	return parseHTTP(got, overTLS, s)
}

// parseHTTP fills s from a response head. It reports false, and touches
// nothing, when b is not one.
func parseHTTP(b []byte, overTLS bool, s *Service) bool {
	if !bytes.HasPrefix(b, []byte("HTTP/")) {
		return false
	}
	status := firstLine(b)
	f := strings.Fields(status)
	if len(f) < 2 {
		return false
	}
	code, err := strconv.Atoi(f[1])
	if err != nil || code < 100 || code > 599 {
		return false
	}

	s.Source, s.HTTPStatus, s.Banner = "native", code, status
	s.Name = "http"
	if overTLS {
		s.Name = "https"
	}
	head, _, _ := bytes.Cut(b, []byte("\r\n\r\n"))
	for _, ln := range bytes.Split(head, []byte("\r\n"))[1:] {
		k, v, ok := bytes.Cut(ln, []byte(":"))
		if !ok || !strings.EqualFold(string(bytes.TrimSpace(k)), "server") {
			continue
		}
		server := sanitize(string(v))
		s.ExtraInfo = server
		// "nginx/1.25.3 (Ubuntu)" → nginx / 1.25.3. A server that names itself
		// without a version ("cloudflare", "gws") is all product.
		first, _, _ := strings.Cut(server, " ")
		s.Product, s.Version, _ = strings.Cut(first, "/")
		break
	}
	return true
}

// askPostgres sends an SSLRequest, the eight bytes a Postgres client opens with
// to ask whether the server will do TLS. A Postgres server answers with exactly
// one byte — 'S' or 'N' — and nothing else answers that way.
func askPostgres(conn net.Conn, s *Service) bool {
	// Postgres answers this from the postmaster before any backend exists, so
	// half the usual wait is already generous.
	_ = conn.SetDeadline(time.Now().Add(nudgeWait / 2))
	if _, err := conn.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
		return false
	}
	var b [1]byte
	if n, _ := conn.Read(b[:]); n != 1 {
		return false
	}
	switch b[0] {
	case 'S':
		s.Banner = "PostgreSQL, TLS offered"
	case 'N':
		s.Banner = "PostgreSQL, no TLS"
	default:
		return false
	}
	s.Name, s.Product, s.Source = "postgresql", "PostgreSQL", "native"
	return true
}

// askRedis sends PING. Every reply a Redis server can make to it — the pong,
// a demand for auth, a protected-mode refusal — identifies it as Redis.
func askRedis(conn net.Conn, s *Service) bool {
	_ = conn.SetDeadline(time.Now().Add(nudgeWait))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return false
	}
	line := firstLine(readSome(conn, nudgeWait))
	switch {
	case line == "+PONG":
		s.Banner = "Redis, no auth required"
	case strings.HasPrefix(line, "-NOAUTH"):
		s.Banner = "Redis, auth required"
	case strings.HasPrefix(line, "-DENIED"), strings.HasPrefix(line, "-ERR"):
		s.Banner = "Redis: " + line
	default:
		return false
	}
	s.Name, s.Product, s.Source = "redis", "Redis", "native"
	return true
}

// cutN splits s on the n-th occurrence of sep.
func cutN(s, sep string, n int) (before, after string, ok bool) {
	idx := 0
	for i := 0; i < n; i++ {
		j := strings.Index(s[idx:], sep)
		if j < 0 {
			return s, "", false
		}
		idx += j + len(sep)
	}
	return s[:idx-len(sep)], s[idx:], true
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// sanitize makes far-end bytes safe to print, by the same rule as firstLine.
func sanitize(v string) string { return firstLine([]byte(strings.TrimSpace(v))) }
