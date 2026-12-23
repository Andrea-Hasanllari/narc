package cmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/why"
)

// F88: the report on the hook's stdin had no schema key, the one from --json did.
func TestHookGetsTheSameDocumentAsJSON(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.json")
	t.Setenv("HOOK_OUT", out)
	rep := &why.Report{Target: "db.example:5432"}
	runHook(context.Background(), watchSpec{every: time.Second, exec: `cat > "$HOOK_OUT"`}, rep, &why.Report{})
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want, err := whyJSON.encode(rep)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) || !strings.Contains(string(got), `"schema": "narc.why/1"`) {
		t.Errorf("the hook read:\n%s\n--json prints:\n%s", got, want)
	}
}
