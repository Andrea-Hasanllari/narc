package completions

import (
	"os"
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
	for _, m := range regexp.MustCompile(`(?m)^\tcase "([a-z]+)"`).FindAllStringSubmatch(string(main), -1) {
		cmds = append(cmds, m[1])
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
