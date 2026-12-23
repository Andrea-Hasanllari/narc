// Command notices prints THIRD_PARTY_LICENSES.txt: the licences of the code
// that is compiled into a release binary next to narc's own.
//
//	go run ./scripts/notices > notices.tmp && mv notices.tmp THIRD_PARTY_LICENSES.txt
//
// MIT, BSD and Apache-2.0 ask for their text to come with a binary, and MPL-2.0
// for a pointer to the source. The list comes from the packages the release
// builds compile, not from go.mod, which also names what only tests use.
// notices_test.go fails when the file is out of date.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// architectures are the ones .goreleaser.yaml builds, all on Linux.
var architectures = []string{"amd64", "arm64"}

var licenceFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice)(\.(txt|md))?$`)

// goLicence is where the text for Go itself comes from. Some distributions
// package Go without its LICENSE file; this module carries the same one.
const goLicence = "golang.org/x/sys"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}

func run() error {
	// Each text once, with everything it covers: many modules share one.
	covers := map[string][]string{}
	add := func(file, name string) error {
		b, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		text := strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n"))
		if !slices.Contains(covers[text], name) {
			covers[text] = append(covers[text], name)
		}
		return nil
	}

	for _, arch := range architectures {
		pkgs, err := packages(arch)
		if err != nil {
			return err
		}
		for _, p := range pkgs {
			files, err := licences(p.dir, p.root)
			if err != nil {
				return err
			}
			for _, f := range files {
				name := p.module + " " + p.version
				if sub, _ := filepath.Rel(p.root, filepath.Dir(f)); sub != "." {
					name += ", in " + filepath.ToSlash(sub)
				}
				if err := add(f, name+"\n    https://pkg.go.dev/"+p.module+"@"+p.version); err != nil {
					return err
				}
				if p.module == goLicence {
					if err := add(f, "Go, its runtime and standard library\n    https://go.dev/dl/"); err != nil {
						return err
					}
				}
			}
		}
	}

	var texts []string
	for text, names := range covers {
		slices.Sort(names)
		texts = append(texts, text)
	}
	slices.SortFunc(texts, func(a, b string) int { return strings.Compare(covers[a][0], covers[b][0]) })

	var out bytes.Buffer
	out.WriteString("The narc binary contains the software below, each under its own licence.\n" +
		"The address under each name leads to its source code, unmodified by narc.\n" +
		"Written by scripts/notices.\n")
	for _, text := range texts {
		fmt.Fprintf(&out, "\n%s\n\n%s\n\n%s\n", strings.Repeat("=", 78), strings.Join(covers[text], "\n"), text)
	}
	_, err := out.WriteTo(os.Stdout)
	return err
}

type pkg struct{ module, version, root, dir string }

// packages lists what a release build for arch compiles from other modules.
func packages(arch string) ([]pkg, error) {
	cmd := exec.Command("go", "list", "-deps", "-f",
		"{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}\t{{$.Dir}}{{end}}{{end}}",
		"github.com/Andrea-Hasanllari/narc")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}
	var pkgs []pkg
	for line := range strings.Lines(string(b)) {
		f := strings.Split(strings.TrimSpace(line), "\t")
		if len(f) != 4 {
			continue // narc's own packages and the standard library print nothing
		}
		pkgs = append(pkgs, pkg{f[0], f[1], f[2], f[3]})
	}
	if len(pkgs) == 0 {
		return nil, errors.New("go list named no dependencies")
	}
	return pkgs, nil
}

// licences finds the licence files that cover dir: its own and those of every
// folder above it, up to the module's root. A module can contain a copy of
// someone else's code, with that licence beside it.
func licences(dir, root string) ([]string, error) {
	var found []string
	for {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if !e.IsDir() && licenceFile.MatchString(e.Name()) {
				found = append(found, filepath.Join(dir, e.Name()))
			}
		}
		if dir == root {
			break
		}
		dir = filepath.Dir(dir)
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("no licence file in %s", root)
	}
	return found, nil
}
