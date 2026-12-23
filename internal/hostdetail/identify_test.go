package hostdetail

import (
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// serve runs handle on every connection to a fresh loopback port.
func serve(t *testing.T, addr string, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", addr, err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestClassifyGreeting(t *testing.T) {
	mysql := append([]byte{0x4a, 0, 0, 0, 0x0a}, []byte("8.4.2\x00rest-of-handshake")...)
	maria := append([]byte{0x6e, 0, 0, 0, 0x0a}, []byte("5.5.5-10.11.6-MariaDB\x00rest")...)
	denied := append([]byte{0x45, 0, 0, 0, 0xff, 0x6a, 0x04}, []byte("Host '10.0.0.9' is not allowed to connect")...)

	cases := []struct {
		name                  string
		in                    []byte
		port                  int
		svc, product, version string
	}{
		{"openssh", []byte("SSH-2.0-OpenSSH_9.6p1 Debian-3\r\n"), 22, "ssh", "OpenSSH", "9.6p1"},
		{"ssh on an odd port", []byte("SSH-2.0-dropbear_2022.83\r\n"), 2222, "ssh", "dropbear", "2022.83"},
		{"mysql", mysql, 3306, "mysql", "MySQL", "8.4.2"},
		{"mariadb", maria, 3307, "mysql", "MariaDB", "5.5.5-10.11.6-MariaDB"},
		{"mysql refusing by host", denied, 3306, "mysql", "MySQL", ""},
		{"smtp", []byte("220 mail.example.com ESMTP Postfix\r\n"), 2500, "smtp", "", ""},
		{"ftp", []byte("220 ProFTPD Server (FTP) ready\r\n"), 2121, "ftp", "", ""},
		{"imap", []byte("* OK Dovecot ready.\r\n"), 143, "imap", "", ""},
		{"pop3", []byte("+OK POP3 ready\r\n"), 110, "pop3", "", ""},
		{"vnc", []byte("RFB 003.008\n"), 5900, "vnc", "", "003.008"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var s Service
			classifyGreeting(tc.in, tc.port, &s)
			if s.Name != tc.svc || s.Product != tc.product || s.Version != tc.version {
				t.Errorf("got %q/%q/%q, want %q/%q/%q", s.Name, s.Product, s.Version, tc.svc, tc.product, tc.version)
			}
			if strings.ContainsAny(s.Banner, "\x00\x1b\r\n") {
				t.Errorf("banner carries control bytes: %q", s.Banner)
			}
		})
	}
}

func TestParseHTTP(t *testing.T) {
	var s Service
	ok := parseHTTP([]byte("HTTP/1.1 503 Service Unavailable\r\nDate: x\r\nserver: nginx/1.25.3 (Ubuntu)\r\n\r\n"), true, &s)
	if !ok {
		t.Fatal("a valid response head was not recognised")
	}
	if s.Name != "https" || s.Product != "nginx" || s.Version != "1.25.3" || s.HTTPStatus != 503 {
		t.Errorf("got %+v", s)
	}
	if s.Banner != "HTTP/1.1 503 Service Unavailable" {
		t.Errorf("banner = %q", s.Banner)
	}

	for _, junk := range []string{"", "SSH-2.0-x", "HTTP/", "HTTP/1.1 abc OK\r\n\r\n", "HTTP/1.1 999 Nope\r\n\r\n"} {
		var s Service
		if parseHTTP([]byte(junk), false, &s) {
			t.Errorf("%q accepted as an HTTP response", junk)
		}
		if s != (Service{}) {
			t.Errorf("%q modified the service despite being rejected: %+v", junk, s)
		}
	}
}

// A hostile Server header must not reach the terminal as an escape sequence.
func TestParseHTTPSanitisesTheServerHeader(t *testing.T) {
	var s Service
	parseHTTP([]byte("HTTP/1.0 200 OK\r\nServer: evil\x1b[2J\x1b[H/1.0\r\n\r\n"), false, &s)
	for _, f := range []string{s.Product, s.Version, s.ExtraInfo, s.Banner} {
		if strings.ContainsRune(f, 0x1b) {
			t.Errorf("escape byte survived into %q", f)
		}
	}
}

func TestIdentifyHTTPOnAnUnknownPort(t *testing.T) {
	port := serve(t, "127.0.0.1:0", func(c net.Conn) {
		buf := make([]byte, 1024)
		n, _ := c.Read(buf)
		if !strings.HasPrefix(string(buf[:n]), "HEAD / HTTP/1.1\r\nHost: api.test") {
			return
		}
		io.WriteString(c, "HTTP/1.1 204 No Content\r\nServer: testd/2.1\r\n\r\n")
	})
	s := identify(context.Background(), "127.0.0.1", port, Options{ServerName: "api.test"}, nil)
	if s.State != "open" || s.Name != "http" || s.Product != "testd" || s.Version != "2.1" || s.HTTPStatus != 204 {
		t.Errorf("got %+v", s)
	}
	if s.Source != "native" {
		t.Errorf("source = %q, want native", s.Source)
	}
}

// A Postgres moved off 5432 is the case the port table cannot help with.
func TestIdentifyPostgresOnAnUnknownPort(t *testing.T) {
	port := serve(t, "127.0.0.1:0", func(c net.Conn) {
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		// A real server drops anything that is not a startup packet.
		if n == 8 && buf[4] == 0x04 && buf[5] == 0xd2 && buf[6] == 0x16 && buf[7] == 0x2f {
			c.Write([]byte{'N'})
		}
	})
	start := time.Now()
	s := identify(context.Background(), "127.0.0.1", port, Options{}, nil)
	if s.Name != "postgresql" || s.Product != "PostgreSQL" {
		t.Errorf("got %+v", s)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %s to identify a local service", d)
	}
}

func TestIdentifyNamesOnlyFromThePortWhenNothingAnswers(t *testing.T) {
	port := serve(t, "127.0.0.1:0", func(c net.Conn) {
		io.Copy(io.Discard, c) // accepts, reads, never speaks
	})
	s := identify(context.Background(), "127.0.0.1", port, Options{}, nil)
	if s.State != "open" {
		t.Fatalf("state = %q, want open", s.State)
	}
	if s.Source != "port" || s.Name != "unknown" || s.Banner != "" {
		t.Errorf("a silent service was given an identity: %+v", s)
	}
}

// The rule that outranks every other in this file: narc sends nothing to an
// industrial port. EtherNet/IP's 44818 is used because it is the one OT port
// an unprivileged test can bind.
func TestIdentifyNeverWritesToAnIndustrialPort(t *testing.T) {
	const otPort = 44818
	if !IsOT(otPort) {
		t.Fatalf("%d is no longer an OT port; pick another for this test", otPort)
	}
	var got atomic.Int64
	done := make(chan struct{}, 1)
	serve(t, "127.0.0.1:44818", func(c net.Conn) {
		n, _ := io.Copy(io.Discard, c)
		got.Add(n)
		done <- struct{}{}
	})
	s := identify(context.Background(), "127.0.0.1", otPort, Options{ServerName: "plc.test"}, nil)
	if s.State != "open" || s.Name != "ethernet-ip" {
		t.Errorf("got %+v", s)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("server never saw the connection close")
	}
	if n := got.Load(); n != 0 {
		t.Fatalf("narc wrote %d bytes to an industrial port; it must only listen", n)
	}
}

// The same promise for the whole probe, which reads certificates and can ask
// nmap: `narc why plc:44818` sent a TLS ClientHello (F104).
func TestProbeNeverWritesToAnIndustrialPort(t *testing.T) {
	const otPort = 44818
	var got atomic.Int64
	serve(t, "127.0.0.1:44818", func(c net.Conn) {
		n, _ := io.Copy(io.Discard, c)
		got.Add(n)
	})
	r := Probe(context.Background(), "127.0.0.1", []int{otPort}, Options{ServerName: "plc.test", Deep: true, Timeout: 300 * time.Millisecond})
	if len(r.Services) != 1 || r.Services[0].State != "open" || r.DeepScanned {
		t.Errorf("got %+v", r)
	}
	time.Sleep(100 * time.Millisecond) // the listener's last read
	if n := got.Load(); n != 0 {
		t.Errorf("%d bytes were sent to an industrial port", n)
	}
}
