// Command gen builds internal/oui/oui.tsv.gz from the IEEE MA-L registry.
//
//	go generate ./internal/oui
//
// The source is the list IEEE publishes, downloaded from IEEE itself. Its server
// refuses a second download soon after the first (status 418); -src reads a copy
// already on disk instead. Only the prefix and the organisation name are kept;
// addresses are dropped.
//
// Names are shortened the way a person would say them — "Cisco Systems, Inc"
// is "Cisco Systems" — because they go in a table column.
package main

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const registry = "https://standards-oui.ieee.org/oui/oui.csv"

func main() {
	src := flag.String("src", registry, "IEEE MA-L list in CSV: a URL or a file")
	out := flag.String("out", "oui.tsv.gz", "output file")
	flag.Parse()

	n, err := generate(*src, *out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%d prefixes → %s\n", n, *out)
}

func generate(src, out string) (int, error) {
	in, err := open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	entries, err := parse(in)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", src, err)
	}
	if len(entries) < 10000 {
		return 0, fmt.Errorf("only %d entries in %s — not the full registry", len(entries), src)
	}
	f, err := os.Create(out)
	if err != nil {
		return 0, err
	}
	return len(entries), errors.Join(write(f, entries), f.Close())
}

func open(src string) (io.ReadCloser, error) {
	if !strings.HasPrefix(src, "https://") {
		return os.Open(src)
	}
	client := http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Get(src)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: %s", src, resp.Status)
	}
	return resp.Body, nil
}

// parse reads the registry's rows: registry, prefix, organisation, address.
func parse(in io.Reader) (map[string]string, error) {
	rows := csv.NewReader(in)
	head, err := rows.Read()
	if err != nil {
		return nil, err
	}
	if len(head) != 4 || head[1] != "Assignment" || head[2] != "Organization Name" {
		return nil, fmt.Errorf("not IEEE's list: the columns are %q", head)
	}
	entries := map[string]string{}
	for {
		row, err := rows.Read()
		if err == io.EOF {
			return entries, nil
		}
		if err != nil {
			return nil, err
		}
		prefix, name := strings.ToUpper(row[1]), shorten(row[2])
		if len(prefix) != 6 || name == "" {
			continue
		}
		// IEEE lists a few early prefixes under several organisations. Naming
		// one of them would be a guess.
		if had := entries[prefix]; had != "" && had != name {
			name = had + " or " + name
		}
		entries[prefix] = name
	}
}

func write(out io.Writer, entries map[string]string) error {
	prefixes := make([]string, 0, len(entries))
	for p := range entries {
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes)

	zw, err := gzip.NewWriterLevel(out, gzip.BestCompression)
	if err != nil {
		return err
	}
	zw.Name, zw.Comment = "oui.tsv", "IEEE MA-L registry: prefix<TAB>organisation"
	w := bufio.NewWriter(zw)
	for _, p := range prefixes {
		fmt.Fprintf(w, "%s\t%s\n", p, entries[p])
	}
	return errors.Join(w.Flush(), zw.Close())
}

// Corporate suffixes, removed from the end repeatedly ("Co., Ltd." is two).
var suffix = regexp.MustCompile(`(?i)[\s,.]*\b(inc|incorporated|corp|corporate|corporation|co|company|ltd|limited|llc|l\.l\.c|gmbh|ag|s\.?a|s\.?p\.?a|s\.?r\.?l|b\.?v|n\.?v|oy|ab|as|a/s|plc|pty|pte|kg|kk|sas|srl|spa|technologies|technology|electronics)\.?\s*$`)

func shorten(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	orig := s
	for i := 0; i < 4; i++ {
		t := strings.TrimRight(suffix.ReplaceAllString(s, ""), " ,.")
		if t == s || t == "" {
			break
		}
		s = t
	}
	if len(s) < 2 {
		s = orig
	}
	// Shouting names ("HUAWEI TECHNOLOGIES CO.,LTD") are left as the IEEE
	// spells them: narc does not know which capitals are a brand.
	return s
}
