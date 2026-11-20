// Command gen builds internal/oui/oui.tsv.gz from the IEEE MA-L registry.
//
//	go generate ./internal/oui
//
// The source is IEEE's public OUI listing (https://standards-oui.ieee.org/),
// read from the copy most Linux distributions ship as /usr/share/hwdata/oui.txt.
// Only the prefix and the organisation name are kept; addresses are dropped.
// Names are shortened the way a person would say them — "Cisco Systems, Inc"
// is "Cisco Systems" — because they go in a table column.
package main

import (
	"bufio"
	"compress/gzip"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

func main() {
	src := flag.String("src", "/usr/share/hwdata/oui.txt", "IEEE MA-L listing (oui.txt format)")
	out := flag.String("out", "oui.tsv.gz", "output file")
	flag.Parse()

	f, err := os.Open(*src)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()

	entries := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// "286FB9     (base 16)		Nokia Shanghai Bell Co., Ltd."
		line := sc.Text()
		i := strings.Index(line, "(base 16)")
		if i < 0 {
			continue
		}
		prefix := strings.TrimSpace(line[:i])
		name := shorten(strings.TrimSpace(line[i+len("(base 16)"):]))
		if len(prefix) != 6 || name == "" {
			continue
		}
		entries[strings.ToUpper(prefix)] = name
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if len(entries) < 10000 {
		fmt.Fprintf(os.Stderr, "only %d entries in %s — not the full registry\n", len(entries), *src)
		os.Exit(1)
	}

	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	o, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	zw, _ := gzip.NewWriterLevel(o, gzip.BestCompression)
	zw.Name, zw.Comment = "oui.tsv", "IEEE MA-L registry: prefix<TAB>organisation"
	w := bufio.NewWriter(zw)
	for _, k := range keys {
		fmt.Fprintf(w, "%s\t%s\n", k, entries[k])
	}
	if err := w.Flush(); err == nil {
		err = zw.Close()
	}
	if err := o.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%d prefixes → %s\n", len(keys), *out)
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
