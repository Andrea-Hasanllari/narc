package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"strings"
	"testing"
)

const head = "Registry,Assignment,Organization Name,Organization Address\n"

func TestParse(t *testing.T) {
	got, err := parse(strings.NewReader(head +
		"MA-L,E80AB9,\"Cisco Systems, Inc\",80 West Tasman Drive San Jose CA US 94568 \n" +
		"MA-L,00000a,\"Example\tMakers  Co., Ltd\t\",\"1 Road, City\"\n" +
		"MA-L,080030,NETWORK RESEARCH CORPORATION,x\n" +
		"MA-L,080030,CERN,x\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"E80AB9": "Cisco Systems",
		"00000A": "Example Makers", // a tab in a name would split the table's line
		"080030": "NETWORK RESEARCH or CERN",
	}
	if len(got) != len(want) {
		t.Errorf("got %d entries, want %d: %v", len(got), len(want), got)
	}
	for prefix, name := range want {
		if got[prefix] != name {
			t.Errorf("%s = %q, want %q", prefix, got[prefix], name)
		}
	}
}

func TestParseRefusesWhatIsNotTheList(t *testing.T) {
	for name, in := range map[string]string{
		"error page": "<html>try later</html>\n",
		"cut short":  head + "MA-L,E80AB9,\"Cisco Sys",
		"empty":      "",
	} {
		if _, err := parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestWrite(t *testing.T) {
	var buf bytes.Buffer
	if err := write(&buf, map[string]string{"00000B": "B", "00000A": "A"}); err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(zr); string(got) != "00000A\tA\n00000B\tB\n" {
		t.Errorf("got %q", got)
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteReportsAFullDisk(t *testing.T) {
	if write(fullDisk{}, map[string]string{"00000A": "A"}) == nil {
		t.Error("a table that was not written is reported as written")
	}
}
