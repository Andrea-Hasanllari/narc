package db

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

const hostile = "a\x1b]0;OWNED\x07\x1b[31mb\u202e\x9b31m\xffé"

type fixedCollector struct{ r *Report }

func (c fixedCollector) Collect(context.Context) (*Report, error) { return c.r, nil }
func (c fixedCollector) Close() error                             { return nil }

// fillStrings puts s in every string reachable from v, so a field added to the
// report later is covered without anyone remembering this test.
func fillStrings(v reflect.Value, s string) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(s)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Field(i).CanSet() {
				fillStrings(v.Field(i), s)
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fillStrings(v.Index(0), s)
	}
}

func eachString(v reflect.Value, path string, f func(path, s string)) {
	switch v.Kind() {
	case reflect.String:
		f(path, v.String())
	case reflect.Struct:
		for i := range v.NumField() {
			eachString(v.Field(i), path+"."+v.Type().Field(i).Name, f)
		}
	case reflect.Slice:
		for i := range v.Len() {
			eachString(v.Index(i), path+"[]", f)
		}
	}
}

// F69: text from the database must not be able to drive the terminal.
func TestReportTextIsPlain(t *testing.T) {
	r := &Report{}
	fillStrings(reflect.ValueOf(r).Elem(), hostile)
	got, err := plainCollector{fixedCollector{r}}.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	eachString(reflect.ValueOf(*got), "Report", func(path, s string) {
		// These two are narc's own words, never the server's.
		if path == "Report.Engine" || path == "Report.Sessions[].Flags[]" {
			return
		}
		seen++
		if s != "a]0;OWNED[31mb31mé" {
			t.Errorf("%s = %q", path, s)
		}
	})
	if seen < 15 {
		t.Errorf("only %d strings checked", seen)
	}
}

// A server that refuses the login chooses the words narc prints.
func TestConnectErrorIsPlain(t *testing.T) {
	err := scrub("postgres://u:hunter2@192.0.2.1/x", errors.New("FATAL: \x1b]0;OWNED\x07 hunter2\nsecond line"))
	if got := err.Error(); got != "FATAL: ]0;OWNED ****\nsecond line" {
		t.Errorf("got %q", got)
	}
}

func TestTruncQueryCutsCharacters(t *testing.T) {
	got := truncQuery(strings.Repeat("é", 200), 120)
	if !utf8.ValidString(got) || utf8.RuneCountInString(got) != 120 {
		t.Errorf("got %d characters, valid=%v", utf8.RuneCountInString(got), utf8.ValidString(got))
	}
}

func FuzzPlainText(f *testing.F) {
	f.Add(hostile)
	f.Add("select 1 -- 日本語")
	f.Fuzz(func(t *testing.T, s string) {
		got := plainText(s)
		if !utf8.ValidString(got) || strings.ContainsFunc(got, unicode.IsControl) {
			t.Errorf("plainText(%q) = %q", s, got)
		}
		if plainText(got) != got {
			t.Errorf("not stable on %q", s)
		}
	})
}
