package snapshot

import (
	"path/filepath"
	"strings"
	"testing"
)

// Dir must honour $XDG_DATA_HOME, and must ignore a relative one: the XDG Base
// Directory spec says a relative value is invalid and should be treated as unset.
func TestDirXDG(t *testing.T) {
	tests := []struct {
		name string
		xdg  string
		want string // "" = expect the ~/.local/share fallback
	}{
		{"absolute is used", "/var/lib/narcdata", "/var/lib/narcdata/narc/snapshots"},
		{"relative is ignored", "relative/path", ""},
		{"empty is ignored", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_DATA_HOME", tc.xdg)
			got := Dir()
			if tc.want != "" {
				if got != filepath.FromSlash(tc.want) {
					t.Fatalf("Dir() = %q, want %q", got, tc.want)
				}
				return
			}
			if !strings.HasSuffix(got, filepath.Join(".local", "share", "narc", "snapshots")) &&
				!strings.Contains(got, filepath.Join("narc", "snapshots")) {
				t.Fatalf("Dir() = %q, want the ~/.local/share fallback", got)
			}
			if strings.Contains(got, "relative") {
				t.Fatalf("Dir() = %q used a relative XDG_DATA_HOME", got)
			}
		})
	}
}

func TestPortDiff(t *testing.T) {
	tests := []struct {
		name                   string
		a, b                   []int
		wantAdded, wantRemoved string
	}{
		{"no change", []int{22, 80}, []int{22, 80}, "", ""},
		{"opened", []int{22}, []int{22, 443}, "443", ""},
		{"closed", []int{22, 443}, []int{22}, "", "443"},
		{"both", []int{22, 443}, []int{22, 3306}, "3306", "443"},
		{"from nothing", nil, []int{22}, "22", ""},
		{"to nothing", []int{22}, nil, "", "22"},
		{"unsorted input still sorts", []int{80, 22}, []int{3306, 22, 443}, "443,3306", "80"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			added, removed := portDiff(tc.a, tc.b)
			if got := portsKey(added); got != tc.wantAdded {
				t.Errorf("added = %q, want %q", got, tc.wantAdded)
			}
			if got := portsKey(removed); got != tc.wantRemoved {
				t.Errorf("removed = %q, want %q", got, tc.wantRemoved)
			}
		})
	}
}
