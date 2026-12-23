package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Baselines live beside the sweep snapshots, under the same XDG rules, because
// they are the same kind of thing: state narc keeps on disk that holds
// hostnames and MACs. Anything that documents or purges one has to cover the
// other — see `narc snapshots` and "What narc stores" in docs/snapshots.md.
//
// Unlike snapshots there is no rotation. A baseline is a deliberate, named
// reference point; silently pruning the record of how a plant looked when it
// was commissioned would defeat the entire purpose.

// Dir is $XDG_DATA_HOME/narc/baselines, falling back to
// ~/.local/share/narc/baselines. A relative $XDG_DATA_HOME is invalid per the
// spec and ignored, matching snapshot.Dir.
func Dir() string {
	if x := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(x) {
		return filepath.Join(x, "narc", "baselines")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "narc", "baselines")
	}
	return filepath.Join(home, ".local", "share", "narc", "baselines")
}

// DefaultName is used when the operator doesn't name one. Most machines only
// ever have one baseline, and requiring a name for that case is friction at
// exactly the moment — commissioning day — when it is least welcome.
const DefaultName = "default"

// ValidName rejects names that would escape the baseline directory or collide
// with the on-disk layout. A baseline name reaches the filesystem, so this is a
// path-traversal guard, not a style rule.
func ValidName(name string) error {
	if name == "" {
		return fmt.Errorf("baseline name is empty")
	}
	if len(name) > 64 {
		return fmt.Errorf("baseline name is too long (max 64)")
	}
	if name != filepath.Base(name) || name == "." || name == ".." {
		return fmt.Errorf("baseline name %q may not contain a path", name)
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.':
		default:
			return fmt.Errorf("baseline name %q may only contain letters, digits, '-', '_' and '.'", name)
		}
	}
	return nil
}

func path(name string) string { return filepath.Join(Dir(), name+".json") }

// Save writes the baseline, refusing to clobber an existing one unless told to.
// Overwriting the record of a known-good state is not something to do by
// accident on a machine that is currently misbehaving.
func Save(b *Baseline, overwrite bool) (string, error) {
	if err := ValidName(b.Name); err != nil {
		return "", err
	}
	if err := os.MkdirAll(Dir(), 0o700); err != nil {
		return "", err
	}
	p := path(b.Name)
	if !overwrite {
		if _, err := os.Stat(p); err == nil {
			return "", fmt.Errorf("baseline %q already exists (%s) — pass --force to replace it", b.Name, p)
		}
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return "", err
	}
	// Write-then-rename: a baseline half-written by an interrupted run would be
	// worse than none, because drift would silently compare against a truncated
	// record of "known good".
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return p, nil
}

// ErrNone is Load's error when there is no such baseline, as opposed to one that
// is there and can't be used.
var ErrNone = errors.New("no baseline")

// Load reads a baseline by name.
func Load(name string) (*Baseline, error) {
	if err := ValidName(name); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path(name))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w named %q — take one with `narc baseline save`", ErrNone, name)
		}
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("baseline %q is unreadable: %w", name, err)
	}
	if b.Schema != Schema {
		return nil, fmt.Errorf("baseline %q has schema %q, this narc understands %q",
			name, b.Schema, Schema)
	}
	return &b, nil
}

// Entry is one stored baseline, for listing.
type Entry struct {
	Name     string    `json:"name"`
	Host     string    `json:"host,omitempty"`
	Note     string    `json:"note,omitempty"`
	Captured time.Time `json:"captured"`
	Size     int64     `json:"size_bytes"`
	Sweep    string    `json:"sweep,omitempty"`
	Links    int       `json:"links"`
	Ports    int       `json:"listeners"`
}

// List returns the stored baselines, newest first.
func List() ([]Entry, error) {
	des, err := os.ReadDir(Dir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Entry
	for _, de := range des {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(de.Name(), ".json")
		b, err := Load(name)
		if err != nil {
			continue // unreadable or a future schema: not listable, not fatal
		}
		e := Entry{Name: name, Host: b.Host, Note: b.Note, Captured: b.Captured,
			Links: len(b.Links), Ports: len(b.Listeners)}
		if fi, err := de.Info(); err == nil {
			e.Size = fi.Size()
		}
		if b.Sweep != nil {
			e.Sweep = b.Sweep.CIDR
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Captured.After(out[j].Captured) })
	return out, nil
}

// Remove deletes a baseline.
func Remove(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if err := os.Remove(path(name)); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no baseline named %q", name)
		}
		return err
	}
	return nil
}
