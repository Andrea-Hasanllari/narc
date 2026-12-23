package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

// Redaction is the path where site data leaves the site. Everything about it is
// tested against explicit cases rather than trusted, because the failure is
// silent, irreversible once the file is sent, and nobody notices it in review.
func TestRedactAddresses(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		// Kept: these describe the fault and identify nothing outside the site.
		{"rfc1918 class C", "192.168.1.254", "192.168.1.254"},
		{"rfc1918 class A", "10.4.9.1", "10.4.9.1"},
		{"rfc1918 class B", "172.16.5.9", "172.16.5.9"},
		{"loopback", "127.0.0.53", "127.0.0.53"},
		{"link-local", "169.254.1.1", "169.254.1.1"},
		{"carrier-grade NAT", "100.64.3.7", "100.64.3.7"},
		{"unspecified", "0.0.0.0", "0.0.0.0"},
		{"broadcast", "255.255.255.255", "255.255.255.255"},
		// A netmask is not an address. Masking it would destroy information
		// that identifies nobody.
		{"netmask", "255.255.255.0", "255.255.255.0"},
		{"short netmask", "255.240.0.0", "255.240.0.0"},

		// Masked: globally routable, so potentially identifying. Two octets
		// survive so a reader can still tell destinations apart.
		{"public", "35.190.46.17", "35.190.x.x"},
		{"public dns", "8.8.8.8", "8.8.x.x"},

		// IPv6 matters more than IPv4 here: a global prefix is delegated per
		// subscriber line, so it identifies the site far more precisely than a
		// NATted public v4 address does.
		{"global v6", "2001:db8:1111:2222:3333:444:5555:6666", "2001:db8:x"},
		{"global v6 short", "2607:6bc0::10", "2607:6bc0:x"},
		// Ends on "::" — the case a trailing word-boundary anchor silently
		// failed to redact.
		{"global v6 trailing ::", "2600:1901:0:9e23::", "2600:1901:x"},
		{"global v6 double colon", "2600::1", "2600::x"},
		{"v6 loopback", "::1", "::1"},
		{"v6 link-local", "fe80::1", "fe80::1"},
		{"v6 unique-local", "fd00::5", "fd00::5"},
		// Made from the MAC 00:00:5e:00:53:01, and holds all of it.
		{"v6 link-local with a MAC inside", "fe80::200:5eff:fe00:5301", "fe80::200:5eff:fexx:xxxx"},
		{"v6 unique-local with a MAC inside", "fd00::200:5eff:fe00:5301%a0", "fd00::200:5eff:fexx:xxxx%a0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := New("test", "h", true)
			if got := b.redactString(tc.in); got != tc.want {
				t.Errorf("redact(%s) = %s, want %s", tc.in, got, tc.want)
			}
		})
	}
}

// A version string or a duration must not be mistaken for an address.
func TestRedactLeavesNonAddressesAlone(t *testing.T) {
	b := New("test", "h", true)
	// A clock time looks exactly like a short IPv6 address to a regexp; only
	// net.ParseIP tells them apart.
	for _, s := range []string{"narc 1.26.5", "elapsed 4.38s", "1.2.3", "no numbers here",
		"collected at 11:54:05", "12:34:56"} {
		if got := b.redactString(s); got != s {
			t.Errorf("redact(%q) = %q, want it unchanged", s, got)
		}
	}
}

// The OUI identifies the vendor, which diagnoses ("all the failing ports are
// the same NIC model"); the device half identifies the machine.
func TestRedactMACKeepsOUI(t *testing.T) {
	b := New("test", "h", true)
	got := b.redactString("02:00:5e:ab:cd:ef")
	if got != "02:00:5e:xx:xx:xx" {
		t.Errorf("got %q, want the OUI kept and the device half masked", got)
	}
}

// Credentials are stripped whether or not the operator asked for redaction.
// --no-redact is a decision about site identifiability, never about secrets.
func TestCredentialsStrippedInBothModes(t *testing.T) {
	const dsn = `postgres://narc:s3cr3t!@10.0.0.5:5432/narc`
	for _, redact := range []bool{true, false} {
		b := New("test", "h", redact)
		if err := b.AddJSON("x.json", map[string]string{"dsn": dsn}); err != nil {
			t.Fatal(err)
		}
		got := string(b.files[0].data)
		if strings.Contains(got, "s3cr3t") {
			t.Errorf("redact=%v: password survived: %s", redact, got)
		}
		if !strings.Contains(got, "narc:***@") {
			t.Errorf("redact=%v: expected a masked credential, got %s", redact, got)
		}
	}
}

// --no-redact must still leave addresses alone, or the flag does nothing.
func TestNoRedactKeepsAddresses(t *testing.T) {
	b := New("test", "h", false)
	if err := b.AddJSON("x.json", map[string]string{"peer": "35.190.46.17"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b.files[0].data), "35.190.46.17") {
		t.Error("--no-redact masked an address anyway")
	}
}

// The property that makes this design safe over time: redaction runs over the
// serialised JSON, so a field added to any collector later is covered without
// anyone updating this package. This test stands in for that future field.
func TestRedactionCoversUnanticipatedFields(t *testing.T) {
	type FutureCollector struct {
		SomethingNobodyThoughtOf string `json:"something_nobody_thought_of"`
		Nested                   struct {
			AlsoNew []string `json:"also_new"`
		} `json:"nested"`
	}
	var v FutureCollector
	v.SomethingNobodyThoughtOf = "peer 35.190.46.17 via aa:bb:cc:dd:ee:ff"
	v.Nested.AlsoNew = []string{"mysql://root:hunter2@203.0.113.9/db"}

	b := New("test", "h", true)
	if err := b.AddJSON("future.json", v); err != nil {
		t.Fatal(err)
	}
	got := string(b.files[0].data)
	for _, leak := range []string{"35.190.46.17", "aa:bb:cc:dd:ee:ff", "hunter2", "203.0.113.9"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q survived redaction of a field this package has never heard of:\n%s", leak, got)
		}
	}
}

// A collector that fails must become a visible Unknown. Silence here is the
// exact failure the bundle exists to prevent: "narc didn't look" and "narc
// looked and found nothing" must never render the same.
func TestFailedCollectorBecomesAnUnknown(t *testing.T) {
	b := New("test", "h", true)
	b.Ran("nic", "nic.json", 0, errors.New("sysfs unreadable"))

	if len(b.Manifest.Unknowns) != 1 {
		t.Fatalf("a failed collector produced %d unknowns, want 1", len(b.Manifest.Unknowns))
	}
	u := b.Manifest.Unknowns[0]
	if !strings.Contains(u.Why, "sysfs unreadable") {
		t.Errorf("unknown lost the reason: %+v", u)
	}
	if u.Fix == "" {
		t.Error("unknown has no way to answer it next time")
	}
	if b.Manifest.Collectors[0].OK {
		t.Error("failed collector recorded as OK")
	}
}

func TestWriteProducesReadableArchive(t *testing.T) {
	b := New("v1.2.3", "plant-hmi-4", true)
	if err := b.AddJSON("doctor.json", map[string]any{"findings": []string{}}); err != nil {
		t.Fatal(err)
	}
	b.AddText("summary.md", "# hello\n")
	b.Unknown("subnet inventory", "no sweep of 203.0.113.0/24 was run", "narc subnet <CIDR>")
	b.Ran("db", "", 0, errors.New("postgres://u:hunter2@198.51.100.7/x from 00:00:5e:00:53:01"))

	var buf bytes.Buffer
	if err := b.Write(&buf); err != nil {
		t.Fatal(err)
	}

	gz, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatalf("not valid gzip: %v", err)
	}
	tr := tar.NewReader(gz)
	found := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("not valid tar: %v", err)
		}
		data, _ := io.ReadAll(tr)
		found[h.Name] = string(data)
	}

	for _, want := range []string{"narc-bundle/manifest.json", "narc-bundle/doctor.json", "narc-bundle/summary.md"} {
		if _, ok := found[want]; !ok {
			t.Errorf("archive is missing %s (has %v)", want, keys(found))
		}
	}

	var m Manifest
	if err := json.Unmarshal([]byte(found["narc-bundle/manifest.json"]), &m); err != nil {
		t.Fatalf("manifest is not valid JSON: %v", err)
	}
	if m.Schema != Schema {
		t.Errorf("schema = %q, want %q", m.Schema, Schema)
	}
	if m.NarcVersion != "v1.2.3" {
		t.Errorf("version = %q", m.NarcVersion)
	}
	// The manifest leaves the site with the rest (F116).
	for _, secret := range []string{"203.0.113", "198.51.100", "hunter2", "00:53:01"} {
		if strings.Contains(found["narc-bundle/manifest.json"], secret) {
			t.Errorf("the manifest still holds %q", secret)
		}
	}
	if m.Unknowns[0].Fix != "narc subnet <CIDR>" {
		t.Errorf("masking changed the fix: %q", m.Unknowns[0].Fix)
	}
	if len(m.Unknowns) != 2 {
		t.Errorf("manifest lost the unknowns: %+v", m.Unknowns)
	}
	if !strings.Contains(m.Redaction, "masked") {
		t.Errorf("manifest should record what was masked: %q", m.Redaction)
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// The summary is the file people actually read, so its two load-bearing
// properties are asserted: the unknowns appear, and they appear before the
// findings rather than as a footnote.
func TestSummaryPutsUnknownsBeforeFindings(t *testing.T) {
	s := Summary{
		Host: "plant-hmi-4", Verdict: "**1 critical**.",
		Unknowns: []Unknown{{What: "subnet inventory", Why: "no sweep", Fix: "narc subnet"}},
		Sections: []Section{{Title: "Triage (doctor)", Items: []Item{
			{Severity: "critical", Title: "gateway unreachable", Remedy: "check the cable"},
		}}},
		Redacted: true, Policy: "test policy",
	}
	out := s.Render()

	iu := strings.Index(out, "What narc could not determine")
	itr := strings.Index(out, "Triage (doctor)")
	if iu < 0 || itr < 0 {
		t.Fatalf("summary is missing a section:\n%s", out)
	}
	if iu > itr {
		t.Error("the unknowns section comes after the findings; a reader who stops early misses what narc could not see")
	}
	for _, want := range []string{"subnet inventory", "narc subnet", "gateway unreachable", "check the cable"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary omits %q", want)
		}
	}
}

// A clean run must not read as "nothing to worry about" when narc simply
// couldn't look.
func TestSummarySaysWhenNothingWasUnknown(t *testing.T) {
	out := Summary{Verdict: "clean"}.Render()
	if !strings.Contains(out, "every check narc knows how to run, ran") {
		t.Errorf("an empty unknowns list should say so explicitly:\n%s", out)
	}
}
