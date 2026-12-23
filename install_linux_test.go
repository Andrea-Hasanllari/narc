package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The installer runs whole, with two commands replaced on PATH: curl serves a
// local folder, and sha256sum knows only what BusyBox's does, so an option that
// Alpine lacks fails here too.
func TestInstallerVerifiesTheDownload(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("no release build for " + runtime.GOARCH)
	}
	realSum, err := exec.LookPath("sha256sum")
	if err != nil {
		t.Skip("no sha256sum here")
	}
	tarball := "narc_9.9.9_linux_" + runtime.GOARCH + ".tar.gz"
	archive := tarGz(t, "narc", "#!/bin/sh\necho installed\n")
	good := fmt.Sprintf("%x  %s\n", sha256.Sum256(archive), tarball)
	other := fmt.Sprintf("%x  narc_9.9.9_linux_other.tar.gz\n", sha256.Sum256([]byte("other")))

	for _, c := range []struct {
		name, sums, want string
		installed        bool
	}{
		{"listed and intact", other + good, "checksum ok", true},
		{"altered", other + strings.Repeat("0", 64) + "  " + tarball + "\n", "checksum mismatch", false},
		{"not listed", other, "does not list " + tarball, false},
		{"no checksums published", "", "could not download SHA256SUMS", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			web, bin, target := t.TempDir(), t.TempDir(), t.TempDir()
			write(t, filepath.Join(web, tarball), string(archive), 0o644)
			if c.sums != "" {
				write(t, filepath.Join(web, "SHA256SUMS"), c.sums, 0o644)
			}
			// Called as: curl -sSfL -o <file> <url>
			write(t, filepath.Join(bin, "curl"), "#!/bin/sh\ncp \""+web+"/${4##*/}\" \"$3\"\n", 0o755)
			write(t, filepath.Join(bin, "sha256sum"), "#!/bin/sh\ncase \"$*\" in *--*) echo 'unrecognized option' >&2; exit 1;; esac\nexec "+realSum+" \"$@\"\n", 0o755)

			cmd := exec.Command("sh", "install.sh")
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "BINDIR="+target, "VERSION=v9.9.9")
			out, err := cmd.CombinedOutput()
			if (err == nil) != c.installed {
				t.Errorf("exit: %v, want success %v\n%s", err, c.installed, out)
			}
			if !strings.Contains(string(out), c.want) {
				t.Errorf("output lacks %q:\n%s", c.want, out)
			}
			if _, err := os.Stat(filepath.Join(target, "narc")); (err == nil) != c.installed {
				t.Errorf("binary installed: %v, want %v", err == nil, c.installed)
			}
		})
	}
}

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func tarGz(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
