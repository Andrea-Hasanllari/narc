package completions

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Completions are hand-written (narc uses stdlib flag, not cobra), so nothing
// stops them drifting from reality as commands are added. This is what stops
// it: a new command in main.go's dispatch fails the build until every shell
// knows about it.
//
// A completion that silently omits a command is the same class of problem as a
// report that silently omits a check — the user concludes the thing doesn't
// exist.
func TestEveryCommandIsCompletable(t *testing.T) {
	main, err := os.ReadFile("../main.go")
	if err != nil {
		t.Fatal(err)
	}
	var cmds []string
	// The dispatch is a map of name → entry point, plus `version` and `help`
	// handled ahead of it in a switch. Both shapes are read, so neither can
	// grow a command the shells have not been told about.
	for _, re := range []string{`(?m)^\t"([a-z]+)":\s+cmd\.`, `(?m)^\tcase "([a-z]+)"`} {
		for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(string(main), -1) {
			cmds = append(cmds, m[1])
		}
	}
	if len(cmds) < 10 {
		t.Fatalf("only found %d commands in main.go — has the dispatch changed shape?", len(cmds))
	}

	for _, f := range []string{"narc.bash", "narc.zsh", "narc.fish"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		body := string(b)
		for _, c := range cmds {
			if !strings.Contains(body, c) {
				t.Errorf("%s does not offer %q — regenerate it", f, c)
			}
		}
	}
}

// TestEveryFlagIsCompletable builds narc and checks that each flag its --help
// lists is offered by every shell. Completions are generated from that help
// (completions/gen); this is what fails when someone adds a flag and forgets
// to regenerate.
func TestEveryFlagIsCompletable(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := filepath.Join(t.TempDir(), "narc")
	if out, err := exec.Command("go", "build", "-o", bin, "..").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	flagLine := regexp.MustCompile(`^\s{2}(-{1,2}[a-z0-9][a-z0-9-]*)(?:\s+<[^>]+>)?\s{2,}`)
	files := map[string]string{}
	for _, f := range []string{"narc.bash", "narc.zsh", "narc.fish"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		files[f] = string(b)
	}
	for _, args := range [][]string{
		{"ui"}, {"doctor"}, {"why"}, {"path"}, {"nic"}, {"conflicts"}, {"subnet"}, {"conns"}, {"db"},
		{"baseline", "save"}, {"baseline", "list"}, {"drift"}, {"compare"}, {"timeline"}, {"log"},
		{"diff"}, {"bundle"}, {"ot"}, {"caps"}, {"snapshots", "ls"}, {"snapshots", "prune"}, {"snapshots", "purge"},
	} {
		out, _ := exec.Command(bin, append(args, "--help")...).CombinedOutput()
		for _, l := range strings.Split(string(out), "\n") {
			m := flagLine.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			flag := m[1]
			for name, body := range files {
				// fish spells --x as "-l x" and -x as "-s x".
				fishForm := "-l " + strings.TrimLeft(flag, "-")
				if !strings.HasPrefix(flag, "--") {
					fishForm = "-s " + strings.TrimLeft(flag, "-")
				}
				if !strings.Contains(body, flag) && !(name == "narc.fish" && strings.Contains(body, fishForm)) {
					t.Errorf("%s: `narc %s` has %s but the completion does not offer it — go run ./completions/gen <narc>",
						name, strings.Join(args, " "), flag)
				}
			}
		}
	}
}
