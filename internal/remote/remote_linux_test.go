//go:build linux

package remote

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/baseline"
)

const nonce = "narcTESTNONCE"

// frame builds a collection stream the way the remote shell does.
func frame(parts ...string) []byte {
	return []byte(strings.Join(parts, "\n") + "\n")
}

func fileFrame(path, body string) string {
	return nonce + "F " + path + "\n" + body + "\n" + nonce + "E"
}

func TestParseCollectsFiles(t *testing.T) {
	in := frame(
		nonce+"H plant-hmi-4",
		fileFrame("/proc/net/route", "Iface\tDestination\nwlan0\t00000000"),
		fileFrame("/etc/resolv.conf", "nameserver 10.0.0.53"),
		nonce+"X /proc/net/tcp6",
		nonce+"D",
	)
	c, err := Parse(in, nonce)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if c.Hostname != "plant-hmi-4" {
		t.Errorf("hostname = %q", c.Hostname)
	}
	if got, ok := c.File("/etc/resolv.conf"); !ok || string(got) != "nameserver 10.0.0.53" {
		t.Errorf("resolv.conf = %q ok=%v", got, ok)
	}
	// "exists but unreadable" is not the same as "absent", and the difference
	// is the whole reason this field exists.
	if len(c.Unreadable) != 1 || c.Unreadable[0] != "/proc/net/tcp6" {
		t.Errorf("unreadable = %v", c.Unreadable)
	}
}

// A stream cut short must be an error, not a short collection silently treated
// as complete — that would read as "this host has nothing listening".
func TestParseRejectsTruncatedStream(t *testing.T) {
	t.Run("no done marker", func(t *testing.T) {
		in := frame(nonce+"H h", fileFrame("/a", "x"))
		if _, err := Parse(in, nonce); err == nil {
			t.Error("a stream with no completion marker was accepted")
		}
	})
	t.Run("cut inside a file", func(t *testing.T) {
		in := []byte(nonce + "F /a\nsome content but no end marker\n")
		_, err := Parse(in, nonce)
		if err == nil {
			t.Fatal("a stream cut inside a file was accepted")
		}
		if !strings.Contains(err.Error(), "/a") {
			t.Errorf("error should name the file it died in: %v", err)
		}
	})
}

// SSH sessions carry motd, banners and warnings. None of it is framed with our
// nonce, and all of it must be ignored rather than parsed.
func TestParseIgnoresUnframedNoise(t *testing.T) {
	in := frame(
		"Last login: Tue Aug  2 09:00:00 2026 from 10.0.0.9",
		"##########  AUTHORISED USE ONLY  ##########",
		nonce+"H h",
		fileFrame("/a", "content"),
		"Warning: something on stderr got interleaved",
		nonce+"D",
	)
	c, err := Parse(in, nonce)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(c.Files) != 1 {
		t.Errorf("noise leaked into the file set: %v", c.Files)
	}
}

// The nonce is what stops file content from being mistaken for framing. A file
// containing a *different* run's markers must not be able to end this one.
func TestParseIsNotFooledByContentThatLooksLikeFraming(t *testing.T) {
	body := "narcOTHERNONCEE\nnarcOTHERNONCED\nreal content"
	in := frame(nonce+"H h", fileFrame("/a", body), nonce+"D")
	c, err := Parse(in, nonce)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got, _ := c.File("/a")
	if string(got) != body {
		t.Errorf("content was truncated by a foreign marker:\n got %q\nwant %q", got, body)
	}
}

// A hostname is remote-supplied text, the same surface as the service banner
// that produced finding ㉑.
func TestParseSanitisesHostname(t *testing.T) {
	in := frame(nonce+"H \x1b[31mevil\x07host", nonce+"D")
	c, err := Parse(in, nonce)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if strings.ContainsAny(c.Hostname, "\x1b\x07") {
		t.Errorf("control characters survived: %q", c.Hostname)
	}
	// An interface can be called anything, and ssh repeats what the server says.
	in = frame(fileFrame("/sys/class/net/a\x1b]0;x\x07/operstate", "up\x1b[2J"), nonce+"X /p\u009b2J", nonce+"D")
	if c, err = Parse(in, nonce); err != nil {
		t.Fatal(err)
	}
	for path, body := range c.Files {
		if strings.ContainsAny(path+string(body), "\x1b\x07") {
			t.Errorf("control characters survived in %q: %q", path, body)
		}
	}
	if strings.Contains(c.Unreadable[0], "\u009b") || strings.ContainsAny(stderrHint("no\x1b]0;x\x07"), "\x1b\x07") {
		t.Errorf("control characters survived: %q, %q", c.Unreadable, stderrHint("no\x1b]0;x\x07"))
	}
	c, _ = Parse(frame(nonce+"H \x1b[31mevil\x07host", nonce+"D"), nonce)
	if !strings.Contains(c.Hostname, "evil") {
		t.Errorf("sanitising removed the printable text too: %q", c.Hostname)
	}
}

func TestTargetHost(t *testing.T) {
	for in, want := range map[string]string{
		"host": "host", "user@host": "host", "line3-alias": "line3-alias",
		"u@sub.domain.example": "sub.domain.example",
	} {
		if got := Target(in).Host(); got != want {
			t.Errorf("Target(%q).Host() = %q, want %q", in, got, want)
		}
	}
}

// ---- the fs.FS view ------------------------------------------------------

func TestMapFSBehavesLikeADirFS(t *testing.T) {
	c := &Collection{Files: map[string][]byte{
		"/sys/class/net/eth0/type":                     []byte("1\n"),
		"/sys/class/net/eth0/statistics/rx_crc_errors": []byte("7\n"),
		"/sys/class/net/lo/type":                       []byte("772\n"),
	}}
	fsys := c.FS()

	b, err := fs.ReadFile(fsys, "sys/class/net/eth0/type")
	if err != nil || strings.TrimSpace(string(b)) != "1" {
		t.Errorf("ReadFile = %q, %v", b, err)
	}

	// Directories are synthesised from the paths present — the remote side only
	// ever sends files.
	ents, err := fs.ReadDir(fsys, "sys/class/net")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
		if !e.IsDir() {
			t.Errorf("%s should be a directory", e.Name())
		}
	}
	if len(names) != 2 {
		t.Errorf("entries = %v, want eth0 and lo", names)
	}

	if _, err := fs.ReadFile(fsys, "sys/class/net/eth0/nonexistent"); err == nil {
		t.Error("reading an absent file succeeded")
	}

	// fs.Sub is how the nic collector is pointed at the net directory.
	sub, err := fs.Sub(fsys, "sys/class/net")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := fs.ReadFile(sub, "eth0/statistics/rx_crc_errors"); err != nil ||
		strings.TrimSpace(string(b)) != "7" {
		t.Errorf("through fs.Sub: %q %v", b, err)
	}
}

// The whole point of the fs.FS seam: the local nic collector reads a remote
// host with no second implementation. This drives it end to end over collected
// bytes and checks the judgement still fires.
func TestPostureRunsTheRealCollectorsOverCollectedBytes(t *testing.T) {
	stat := func(iface string, kv map[string]string) map[string][]byte {
		out := map[string][]byte{}
		for k, v := range kv {
			out["/sys/class/net/"+iface+"/"+k] = []byte(v + "\n")
		}
		return out
	}
	files := map[string][]byte{}
	for k, v := range stat("eth0", map[string]string{
		"type": "1", "operstate": "up", "carrier": "1", "carrier_changes": "3",
		"speed": "1000", "duplex": "full", "mtu": "1500", "flags": "0x1003",
		"address": "aa:bb:cc:dd:ee:ff",
	}) {
		files[k] = v
	}
	files["/sys/class/net/eth0/statistics/rx_crc_errors"] = []byte("42\n")
	files["/proc/net/tcp"] = []byte(
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
			"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000 100 0 0 10 0\n")
	files["/proc/net/route"] = []byte("Iface\tDestination\tGateway\nwlan0\t00000000\tFE01A8C0\n")
	files["/etc/resolv.conf"] = []byte("# comment\nnameserver 10.0.0.53\nsearch corp.lan\n")

	c := &Collection{Hostname: "plant-hmi-4", Files: files}
	p, err := c.BuildPosture()
	if err != nil {
		t.Fatal(err)
	}

	if len(p.Links) != 1 || p.Links[0].Name != "eth0" {
		t.Fatalf("links = %+v", p.Links)
	}
	l := p.Links[0]
	if !l.Carrier || l.MTU != 1500 || l.Speed != 1000 || l.Stats.RxCRCErrors != 42 {
		t.Errorf("link decoded wrong: %+v", l)
	}
	if len(p.Listeners) != 1 || p.Listeners[0].LocalPort != 8080 {
		t.Errorf("listeners = %+v", p.Listeners)
	}
	if p.Location.Gateway != "192.168.1.254" || p.Location.Iface != "wlan0" {
		t.Errorf("location = %+v", p.Location)
	}
	if len(p.Location.Resolvers) != 1 || p.Location.Resolvers[0] != "10.0.0.53" {
		t.Errorf("resolvers = %v", p.Location.Resolvers)
	}

	// The fidelity a remote posture loses must travel with it.
	joined := strings.Join(p.Limits, " ")
	if !strings.Contains(joined, "systemd unit") {
		t.Errorf("limits do not record the missing attribution: %v", p.Limits)
	}
}

// A host that returned no socket tables has an empty listener list for a reason
// that is not "nothing is listening", and must say so.
func TestPostureDistinguishesEmptyFromUnread(t *testing.T) {
	c := &Collection{Files: map[string][]byte{"/etc/resolv.conf": []byte("nameserver 1.1.1.1")}}
	p, err := c.BuildPosture()
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(p.Limits, " ")
	if !strings.Contains(joined, "not empty-because-nothing-listens") {
		t.Errorf("an unread socket table was not distinguished from an empty one: %v", p.Limits)
	}
}

func TestParseRoute(t *testing.T) {
	// Gateway is little-endian hex, same encoding as /proc/net/tcp.
	iface, gw := parseRoute("Iface\tDest\tGateway\neth0\t00000000\t0101A8C0\neth0\t0001A8C0\t00000000\n")
	if iface != "eth0" || gw != "192.168.1.1" {
		t.Errorf("got %q %q, want eth0 192.168.1.1", iface, gw)
	}
	if _, gw := parseRoute("Iface\tDest\tGateway\neth0\t0001A8C0\t00000000\n"); gw != "" {
		t.Errorf("a table with no default route returned a gateway: %q", gw)
	}
	// BUG-12: `default dev wg0` has no next hop. It is not "0.0.0.0", or a
	// remote baseline and a local one disagree about the same host.
	if iface, gw := parseRoute("Iface\tDest\tGateway\nwg0\t00000000\t00000000\n"); iface != "wg0" || gw != "" {
		t.Errorf("point-to-point default: got %q %q, want wg0 and no gateway", iface, gw)
	}
}

// ---- the transport, against a stand-in for ssh ---------------------------

// TestCollectRunsTheScript drives Collect through a fake "ssh" that runs the
// piped script locally. It exercises the real script, the real framing and the
// real parser without needing an SSH server.
func TestCollectRunsTheScript(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "fakessh")
	// Consume ssh's flags and target, then run the script from stdin.
	body := "#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) shift 2;; *) shift;; esac; done\nexec /bin/sh\n"
	if err := os.WriteFile(stub, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}

	o := DefaultOptions()
	o.Command = stub
	c, err := Collect(context.Background(), Target("someone@somewhere"), o)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if c.Hostname == "" {
		t.Error("no hostname came back")
	}
	if len(c.Files) == 0 {
		t.Fatal("no files came back")
	}
	// Whatever this machine is, /proc/net/tcp exists and is readable.
	if _, ok := c.File("/proc/net/tcp"); !ok {
		t.Errorf("expected /proc/net/tcp among %d files", len(c.Files))
	}
	if c.Target != "someone@somewhere" {
		t.Errorf("target = %q", c.Target)
	}
}

// A transport failure must be an error, never an empty-but-successful
// collection that would later read as a host with nothing on it.
func TestCollectFailsLoudlyWhenSSHFails(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "failing")
	body := "#!/bin/sh\necho 'ssh: Could not resolve hostname nope' >&2\nexit 255\n"
	if err := os.WriteFile(stub, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	o := DefaultOptions()
	o.Command = stub
	_, err := Collect(context.Background(), Target("nope"), o)
	if err == nil {
		t.Fatal("a failed ssh returned no error")
	}
	// The operator needs ssh's own message, not just "exit status 255".
	if !strings.Contains(err.Error(), "Could not resolve hostname") {
		t.Errorf("error should carry ssh's stderr: %v", err)
	}
}

// ssh reads a host that starts with "-" as an option, and one of its options
// runs a command here (F103).
func TestCollectRefusesAnOptionAsHost(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	o := stubSSH(t, "touch "+ran)
	if _, err := Collect(context.Background(), Target("-oProxyCommand=touch x"), o); err == nil {
		t.Error("an ssh option was accepted as a host")
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("ssh was started")
	}
}

func TestCollectEndsTheOptionsBeforeTheHost(t *testing.T) {
	args := filepath.Join(t.TempDir(), "args")
	_, _ = Collect(context.Background(), Target("host"), stubSSH(t, `echo "$@" >`+args))
	got, err := os.ReadFile(args)
	if err != nil || !strings.HasSuffix(strings.TrimSpace(string(got)), "-- host sh") {
		t.Errorf("ssh was called with %q (%v)", got, err)
	}
}

// A ProxyCommand outlives the ssh that started it and keeps its pipes open.
func TestCollectKeepsItsTimeoutWhenAChildHoldsThePipes(t *testing.T) {
	o := stubSSH(t, "sleep 20 & sleep 20")
	o.Timeout = 200 * time.Millisecond
	start := time.Now()
	_, err := Collect(context.Background(), Target("host"), o)
	if err == nil || !strings.Contains(err.Error(), "200ms") {
		t.Errorf("err = %v, want one that names the timeout", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %s", took)
	}
}

func TestCollectStopsReadingAHostThatNeverStopsSending(t *testing.T) {
	_, err := Collect(context.Background(), Target("host"), stubSSH(t, "exec cat /dev/zero"))
	if err == nil || !strings.Contains(err.Error(), "64 MB") {
		t.Errorf("err = %v, want one that names the limit", err)
	}
}

// stubSSH stands in for ssh with a shell script.
func stubSSH(t *testing.T, script string) Options {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	o := DefaultOptions()
	o.Command = path
	return o
}

func FuzzParse(f *testing.F) {
	f.Add(frame(nonce+"H h", fileFrame("/a", "b"), nonce+"D"))
	f.Add([]byte(nonce + "F /a\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		c, _ := Parse(b, nonce)
		if c != nil {
			// The FS view must survive anything the parser accepted.
			fs.WalkDir(c.FS(), ".", func(p string, d fs.DirEntry, err error) error { return nil })
			_, _ = c.BuildPosture()
		}
	})
}

func TestPostureNamesTheTableItCouldNotRead(t *testing.T) {
	c := &Collection{Files: map[string][]byte{"/proc/net/tcp": []byte("  sl\n")}, Unreadable: []string{"/proc/net/tcp6"}}
	p, err := c.BuildPosture()
	if err != nil {
		t.Fatal(err)
	}
	// udp and udp6 are not there at all, which is a kernel's own business.
	if !slices.Equal(p.Unread, []string{baseline.PartLinks, baseline.PartResolvers, baseline.PartRoute, "tcp6"}) || !strings.Contains(strings.Join(p.Limits, " "), "/proc/net/tcp6") {
		t.Errorf("unread %q, limits %q", p.Unread, p.Limits)
	}
}
