package cmd

import (
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/scan"
)

// ⑩ A flag that was typed and then dropped is worse than one that errors: the
// user believes they got what they asked for. Only flags the mode genuinely
// cannot honour belong in the ignored set — a default value must never trip it.
func TestRejectIgnoredFlags(t *testing.T) {
	ignored := map[string]string{"json": "run it without --watch"}

	tests := []struct {
		name    string
		args    []string
		wantErr string // substring; "" = expect no error
	}{
		{name: "nothing typed", args: []string{"--watch"}},
		{name: "an honoured flag", args: []string{"--watch", "--flagged"}},
		{name: "the ignored flag", args: []string{"--watch", "--json"}, wantErr: "--json does nothing with --watch"},
		{name: "carries the advice", args: []string{"--json"}, wantErr: "run it without --watch"},
		// The default is false, so an unmentioned --json must stay silent even
		// though its value is readable.
		{name: "default value is not 'typed'", args: []string{}},
		// ...and an explicit false still counts as typed: the user said it.
		{name: "explicit false is still typed", args: []string{"--json=false"}, wantErr: "--json does nothing"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			fs.Bool("json", false, "")
			fs.Bool("watch", false, "")
			fs.Bool("flagged", false, "")
			if err := fs.Parse(tc.args); err != nil {
				t.Fatalf("parse: %v", err)
			}

			err := rejectIgnoredFlags(fs, "--watch", ignored)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("got error %v, want none", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("got no error, want one containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestAtLeastOne(t *testing.T) {
	if err := atLeastOne("close-wait", 1); err != nil {
		t.Errorf("1 should be accepted: %v", err)
	}
	for _, v := range []int{0, -1} {
		err := atLeastOne("close-wait", v)
		if err == nil {
			t.Errorf("atLeastOne(%d) = nil, want an error", v)
			continue
		}
		if !strings.Contains(err.Error(), "--close-wait") {
			t.Errorf("error %q should name the flag", err)
		}
	}
}

func TestParsePortsNamedSets(t *testing.T) {
	got, err := parsePorts("ot")
	if err != nil {
		t.Fatalf("ot: %v", err)
	}
	if len(got) != len(scan.OTPorts) {
		t.Errorf("ot expanded to %d ports, want %d", len(got), len(scan.OTPorts))
	}

	// Mixing sets and numbers, with an overlap that must not duplicate: a
	// duplicated port is a second probe to the same PLC, which is exactly what
	// the OT caution exists to avoid.
	got, err = parsePorts("default,ot,502,22")
	if err != nil {
		t.Fatalf("mixed: %v", err)
	}
	seen := map[int]bool{}
	for _, p := range got {
		if seen[p] {
			t.Errorf("port %d appears twice", p)
		}
		seen[p] = true
	}
	if !seen[502] || !seen[22] {
		t.Errorf("mixed set lost a port: %v", got)
	}

	if _, err := parsePorts("nope"); err == nil {
		t.Error("an unknown set name was accepted")
	}
	if _, err := parsePorts("70000"); err == nil {
		t.Error("an out-of-range port was accepted")
	}
}

// onTerminal makes the code under test believe stdout is (or is not) a
// terminal, which decides between the panel and a batch run.
func onTerminal(t *testing.T, tty bool) {
	t.Helper()
	old := stdoutIsTTY
	stdoutIsTTY = func() bool { return tty }
	t.Cleanup(func() { stdoutIsTTY = old })
}

// --snapshot only means something for a batch run; the panel records every
// sweep already. Accepting it silently there would imply narc was about to do
// something it wasn't.
func TestSnapshotFlagIsRejectedForThePanel(t *testing.T) {
	onTerminal(t, true)
	err := Subnet([]string{"--snapshot", "127.0.0.1/32"})
	if err == nil {
		t.Fatal("--snapshot was accepted for the panel")
	}
	if !strings.Contains(err.Error(), "only meaningful for a batch run") {
		t.Errorf("error should explain why: %v", err)
	}
}

func TestSnapshotAndNoSnapshotContradict(t *testing.T) {
	err := Subnet([]string{"--json", "--snapshot", "--no-snapshot", "127.0.0.1/32"})
	if err == nil {
		t.Fatal("contradictory flags were accepted")
	}
	if !strings.Contains(err.Error(), "contradict") {
		t.Errorf("error should name the contradiction: %v", err)
	}
}

func TestNearest(t *testing.T) {
	cmds := []string{"doctor", "why", "path", "nic", "subnet", "db", "conns", "ot", "drift", "diff", "log"}
	cases := map[string]string{
		"docter":  "doctor",
		"doctr":   "doctor",
		"subnets": "subnet",
		"con":     "conns",
		"conn":    "conns",
		"xyzzy":   "",
		"wy":      "why",
		"dif":     "diff",
		"d":       "", // one letter could be anything
	}
	for typo, want := range cases {
		if got := Nearest(typo, cmds); got != want {
			t.Errorf("Nearest(%q) = %q, want %q", typo, got, want)
		}
	}
}

func TestCountsCSVFoldsTheTail(t *testing.T) {
	got := countsCSV(map[string]int{"ESTABLISHED": 9, "TIME_WAIT": 4, "CLOSE_WAIT": 4, "LISTEN": 1, "SYN_SENT": 1}, 3)
	want := "ESTABLISHED 9 · CLOSE_WAIT 4 · TIME_WAIT 4 · +2 more"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// `narc baseline save known-good` used to save "default": the positional was
// dropped without a word.
func TestNameArg(t *testing.T) {
	newFS := func() *flag.FlagSet {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.String("name", "default", "")
		fs.String("note", "", "")
		return fs
	}
	cases := []struct {
		args    []string
		want    string
		wantErr string
	}{
		{nil, "default", ""},
		{[]string{"known-good"}, "known-good", ""},
		{[]string{"known-good", "--note", "x"}, "known-good", ""},
		{[]string{"--note", "x", "known-good"}, "known-good", ""},
		{[]string{"--name", "pre"}, "pre", ""},
		{[]string{"pre", "--name", "pre"}, "pre", ""},
		{[]string{"a", "--name", "b"}, "", "two names"},
		{[]string{"a", "b"}, "", "one name at a time"},
	}
	for _, c := range cases {
		fs := newFS()
		pos, err := parseInterleaved(fs, c.args)
		if err != nil {
			t.Fatal(err)
		}
		got, err := nameArg(pos, fs, "name")
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%v: err = %v, want %q", c.args, err, c.wantErr)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%v: got %q, %v; want %q", c.args, got, err, c.want)
		}
	}
}

func TestWrapLines(t *testing.T) {
	text := "the host is up and answering pings, but tcp/12345 is being dropped. this is a firewall"
	got := wrapLines(text, 40, 40)
	for _, l := range got {
		if len(l) > 40 {
			t.Errorf("line %q is %d wide", l, len(l))
		}
	}
	if strings.Join(got, " ") != text {
		t.Errorf("wrapping lost or changed words: %q", got)
	}
	// A long command is kept whole so it can still be copied.
	cmd := "iptables -t mangle -A FORWARD -p tcp --syn -j TCPMSS --set-mss 1244"
	got = wrapLines("clamp MSS: "+strings.ReplaceAll(cmd, " ", " "), 20, 20)
	if len(got) != 2 {
		t.Errorf("an unbreakable word should get its own line, got %q", got)
	}
	if got := wrapLines("short", 0, 0); len(got) != 1 {
		t.Errorf("width 0 means no wrapping, got %q", got)
	}
}

func TestPickPathAddr(t *testing.T) {
	addrs := []string{"192.0.2.1", "2001:db8::1"}
	if a, err := pickPathAddr("x", addrs, true, false); err != nil || a != "192.0.2.1" {
		t.Errorf("-4: %q %v", a, err)
	}
	if a, err := pickPathAddr("x", addrs, false, true); err != nil || a != "2001:db8::1" {
		t.Errorf("-6: %q %v", a, err)
	}
	if _, err := pickPathAddr("x", []string{"192.0.2.1"}, false, true); err == nil ||
		!strings.Contains(err.Error(), "no IPv6 address") {
		t.Errorf("-6 on a v4-only name: %v", err)
	}
}

func TestWatchSpecValidate(t *testing.T) {
	for _, c := range []struct {
		w  watchSpec
		ok bool
	}{
		{watchSpec{}, true},
		{watchSpec{every: 30 * time.Second, untilChange: true, exec: "true"}, true},
		{watchSpec{untilChange: true}, false},
		{watchSpec{exec: "true"}, false},
		{watchSpec{every: 500 * time.Millisecond}, false},
	} {
		if err := c.w.validate(); (err == nil) != c.ok {
			t.Errorf("%+v: err %v", c.w, err)
		}
	}
}

// The flag package reads a `backquoted` word in a usage string as the name of
// the flag's argument, so `--no-snapshot` once rendered as
// "--no-snapshot <narc snapshots>" — a boolean that seemed to take a value.
func TestFlagUsageHasNoBackquotes(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	re := regexp.MustCompile(`fs\.(Bool|String|Int|Duration|Float64|Uint)(Var)?\(.*"[^"]*` + "`" + `[^"]*"\)`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(b), "\n") {
			if re.MatchString(l) {
				t.Errorf("%s:%d: a backquote in a flag's usage becomes its argument name in --help", f, i+1)
			}
		}
	}
}

// F35/F36: a typo'd flag is a UsageError (main exits 64, never a verdict code)
// and prints no usage; asked-for help goes to stdout.
func TestParseFlagsUsageContract(t *testing.T) {
	defer func() { helpOut = os.Stderr }()

	newFS := func(printed *int) *flag.FlagSet {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.Bool("json", false, "")
		fs.Usage = func() { *printed++ }
		return fs
	}

	var printed int
	err := parseFlags(newFS(&printed), []string{"--jsn"})
	var ue UsageError
	if !errors.As(err, &ue) {
		t.Fatalf("unknown flag: got %v, want a UsageError", err)
	}
	if printed != 0 {
		t.Errorf("unknown flag printed the usage %d time(s); main prints one line instead", printed)
	}
	if helpOut != os.Stderr {
		t.Errorf("a mistake moved usage output to stdout")
	}

	printed = 0
	err = parseFlags(newFS(&printed), []string{"--help"})
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("--help: got %v, want flag.ErrHelp", err)
	}
	if printed != 1 {
		t.Errorf("--help printed the usage %d time(s), want 1", printed)
	}
	if helpOut != os.Stdout {
		t.Errorf("asked-for help is not on stdout")
	}
}

// F125: these exited 69, "narc could not do the job", which is for a script to
// try again.
func TestAMistypedTargetIsAUsageError(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	for name, err := range map[string]error{
		"path port":      Path([]string{"127.0.0.1:99999"}),
		"path empty":     Path([]string{""}),
		"path -6 on v4":  Path([]string{"-6", "127.0.0.1"}),
		"subnet":         Subnet([]string{"notacidr"}),
		"subnet too big": Subnet([]string{"10.0.0.0/8"}),
		"ot port":        OTProbe([]string{"--yes", "127.0.0.1:99999"}),
		"save":           Baseline([]string{"save", "a/b"}),
		"show":           Baseline([]string{"show", "a/b"}),
		"rm":             Baseline([]string{"rm", "a/b"}),
		"drift":          Drift([]string{"--baseline", "a/b"}),
		"compare":        Compare([]string{"a", "a/b"}),
	} {
		var ue UsageError
		if !errors.As(err, &ue) {
			t.Errorf("%s: %T %v", name, err, err)
		}
	}
	// A right name with nothing behind it is not a typing mistake.
	var ue UsageError
	if err := Baseline([]string{"show", "a"}); err == nil || errors.As(err, &ue) {
		t.Errorf("show a: %T %v", err, err)
	}
}

func TestAnArgumentIsNeverDropped(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	for name, run := range map[string]func() error{
		"doctor":      func() error { return Doctor([]string{"db01", "--json"}) },
		"conflicts":   func() error { return Conflicts([]string{"x"}) },
		"nic":         func() error { return Nic([]string{"eth0"}) },
		"conns":       func() error { return Conns([]string{"x"}) },
		"caps":        func() error { return Caps([]string{"x"}) },
		"bundle":      func() error { return Bundle([]string{"x"}) },
		"ui":          func() error { return App([]string{"x"}) },
		"timeline":    func() error { return Timeline([]string{"x"}) },
		"baseline ls": func() error { return Baseline([]string{"list", "x"}) },
		"ls":          func() error { return Snapshots([]string{"ls", "x"}) },
		"prune":       func() error { return Snapshots([]string{"prune", "192.0.2.0/24"}) },
		"purge":       func() error { return Snapshots([]string{"purge", "--yes", "192.0.2.0/24"}) },
		"path":        func() error { return Path([]string{"127.0.0.1", "127.0.0.2"}) },
		"subnet":      func() error { return Subnet([]string{"127.0.0.1", "127.0.0.2"}) },
	} {
		var ue UsageError
		if err := run(); !errors.As(err, &ue) {
			t.Errorf("%s: %T %v", name, err, err)
		}
	}
	err := DB([]string{"pg", "postgres://u:hunter2@db.example/x", "more"})
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("db: %v", err)
	}
}

func TestDevNullIsNoTerminal(t *testing.T) {
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = null
	defer func() { os.Stdout = old; null.Close() }()
	if stdoutIsTTY() {
		t.Error("a sweep with its output thrown away would open the panel")
	}
}
