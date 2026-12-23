package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The licences of what is compiled in have to travel with the binary, so the
// file has to follow go.mod, and the archive has to hold the file.
func TestThirdPartyLicencesAreCurrentAndShipped(t *testing.T) {
	cmd := exec.Command("go", "run", "./scripts/notices")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	want, err := cmd.Output()
	if err != nil {
		t.Fatalf("scripts/notices: %v\n%s", err, stderr.String())
	}
	got, err := os.ReadFile("THIRD_PARTY_LICENSES.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("THIRD_PARTY_LICENSES.txt is out of date: go run ./scripts/notices > notices.tmp && mv notices.tmp THIRD_PARTY_LICENSES.txt")
	}

	release, err := os.ReadFile(".goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"LICENSE", "THIRD_PARTY_LICENSES.txt"} {
		if !strings.Contains(string(release), "\n      - "+name+"\n") {
			t.Errorf(".goreleaser.yaml does not put %s in the archive", name)
		}
	}
}
