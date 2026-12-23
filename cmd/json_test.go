package cmd

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/baseline"
	"github.com/Andrea-Hasanllari/narc/internal/bundle"
	"github.com/Andrea-Hasanllari/narc/internal/conflict"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/nic"
	"github.com/Andrea-Hasanllari/narc/internal/why"
)

var update = flag.Bool("update", false, "write testdata/json from the current types")

// sample is the document as narc would print it. full has every field filled in,
// omitempty ones too, so no key can hide by being empty. The other one has one
// empty element in each list and nothing else: the keys that are always there.
func (d jsonDoc[T]) sample(full bool) ([]byte, error) {
	v := reflect.New(reflect.TypeFor[T]()).Elem()
	doc := v
	if v.Kind() == reflect.Pointer {
		v.Set(reflect.New(v.Type().Elem()))
		doc = v.Elem()
	}
	if err := fillSample(doc, full, 0); err != nil {
		return nil, err
	}
	// The stored documents write their own schema.
	for name, schema := range map[string]string{"baseline": baseline.Schema, "bundle": bundle.Schema} {
		if d.name == name {
			doc.FieldByName("Schema").SetString(schema)
		}
	}
	return d.encode(v.Interface().(T))
}

func (d jsonDoc[T]) id() (string, int) { return d.name, d.version }

type contractDoc interface {
	id() (name string, version int)
	sample(full bool) ([]byte, error)
}

var bundleManifest = jsonDoc[bundle.Manifest]{"bundle", 1}

var contract = []contractDoc{
	baselineJSON, baselineListJSON, capsJSON, compareJSON, conflictsJSON, connsJSON, dbJSON, diffJSON, doctorJSON,
	driftJSON, logJSON, nicJSON, otJSON, pathJSON, snapshotsJSON, subnetJSON, timelineJSON, whyJSON, bundleManifest,
}

// TestJSONContract holds every --json document to testdata/json. A key that is
// gone, no longer always there, or of another type breaks the scripts that read
// it, and so does a value like "warning" that gets another name. That needs a new
// version number, which is a new file here. A new key only needs
//
//	go test ./cmd -run TestJSONContract -update
//
// What it can't see is a key that keeps all that and changes meaning.
func TestJSONContract(t *testing.T) {
	for _, d := range contract {
		name, version := d.id()
		for kind, full := range map[string]bool{"full": true, "least": false} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				got, err := d.sample(full)
				if err != nil {
					t.Fatal(err)
				}
				file := filepath.Join("testdata", "json", fmt.Sprintf("%s.%d.%s.json", name, version, kind))
				want, err := os.ReadFile(file)
				if err != nil && !(*update && os.IsNotExist(err)) {
					t.Fatal(err)
				}
				if err == nil {
					gone, added := compareShapes(t, want, got)
					if len(gone) > 0 {
						t.Fatalf("this breaks scripts; put it back, or raise the document's version in json.go "+
							"(and its Schema, if it is stored) and run with -update:\n  %s", strings.Join(gone, "\n  "))
					}
					if len(added) > 0 && !*update {
						t.Fatalf("new, and not in %s; run with -update:\n  %s", file, strings.Join(added, "\n  "))
					}
				}
				if *update {
					if err := os.WriteFile(file, got, 0o644); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

// Every document cmd declares is in the contract under a name of its own, and
// nothing in cmd writes JSON around it.
func TestEveryJSONDocumentIsInTheContract(t *testing.T) {
	known := map[string]bool{}
	for _, d := range contract {
		name, _ := d.id()
		known[name] = true
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				switch call := fmt.Sprintf("%s.%s", n.X, n.Sel); call {
				case "json.Marshal", "json.MarshalIndent", "json.NewEncoder", "jsonout.Marshal":
					if file != "json.go" {
						t.Errorf("%s calls %s: declare a jsonDoc in json.go and write through it", file, call)
					}
				}
			case *ast.CompositeLit:
				ix, ok := n.Type.(*ast.IndexExpr)
				if !ok || fmt.Sprint(ix.X) != "jsonDoc" {
					return true
				}
				name := strings.Trim(n.Elts[0].(*ast.BasicLit).Value, `"`)
				if !known[name] || seen[name] {
					t.Errorf("%s: %q is declared twice, or is not in the contract list in json_test.go", file, name)
				}
				seen[name] = true
			}
			return true
		})
	}
	if len(seen) != len(contract)-1 { // all but the bundle's manifest
		t.Errorf("found %d documents in cmd and %d in the contract", len(seen), len(contract)-1)
	}
}

// Scripts select on these words, and a sample holds only one of each kind.
func TestJSONWords(t *testing.T) {
	severities := `["info","warning","critical"]`
	for _, tc := range []struct {
		values any
		want   string
	}{
		{[]doctor.Severity{doctor.Info, doctor.Warning, doctor.Critical}, severities},
		{[]nic.Severity{nic.Info, nic.Warning, nic.Critical}, severities},
		{[]conflict.Severity{conflict.Info, conflict.Warning, conflict.Critical}, severities},
		{[]why.Status{why.OK, why.NA, why.Skipped, why.Unreached, why.Degraded, why.Broken},
			`["ok","n/a","skipped","unreached","degraded","broken"]`},
	} {
		if got, err := json.Marshal(tc.values); err != nil || string(got) != tc.want {
			t.Errorf("%T: %s, want %s (%v)", tc.values, got, tc.want, err)
		}
	}
}

func TestShapesTellABreakFromAnAddition(t *testing.T) {
	old := `{"a": 1, "at": "2026-01-02T03:04:05Z", "list": [{"x": "warning"}]}`
	for _, tc := range []struct{ name, now, gone, added string }{
		{"same", old, "", ""},
		{"a new key", `{"a": 1, "at": "2026-01-02T03:04:05Z", "list": [{"x": "warning", "y": true}]}`, "", ".list[].y bool"},
		{"a key gone", `{"a": 1, "at": "2026-01-02T03:04:05Z", "list": [{}]}`, `.list[].x "warning"`, ""},
		{"a fraction", `{"a": 1.5, "at": "2026-01-02T03:04:05Z", "list": [{"x": "warning"}]}`, ".a integer", ".a fraction"},
		{"null", `{"a": null, "at": "2026-01-02T03:04:05Z", "list": [{"x": "warning"}]}`, ".a integer", ".a null"},
		{"a time as text", `{"a": 1, "at": "text", "list": [{"x": "warning"}]}`, ".at time", `.at "text"`},
		{"another word", `{"a": 1, "at": "2026-01-02T03:04:05Z", "list": [{"x": "warn"}]}`, `.list[].x "warning"`, `.list[].x "warn"`},
	} {
		gone, added := compareShapes(t, []byte(old), []byte(tc.now))
		if strings.Join(gone, ",") != tc.gone || strings.Join(added, ",") != tc.added {
			t.Errorf("%s: gone %q, added %q", tc.name, gone, added)
		}
	}
}

func compareShapes(t *testing.T, want, got []byte) (gone, added []string) {
	t.Helper()
	shape := func(b []byte) map[string]bool {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		walkShape("", v, out)
		return out
	}
	missing := func(from, in map[string]bool) (out []string) {
		for _, k := range slices.Sorted(maps.Keys(from)) {
			if !in[k] {
				out = append(out, k)
			}
		}
		return out
	}
	w, g := shape(want), shape(got)
	return missing(w, g), missing(g, w)
}

func walkShape(at string, v any, out map[string]bool) {
	kind := "null"
	switch v := v.(type) {
	case map[string]any:
		kind = "object"
		for k, e := range v {
			walkShape(at+"."+k, e, out)
		}
	case []any:
		kind = "list"
		for _, e := range v {
			walkShape(at+"[]", e, out)
		}
	case string:
		kind = strconv.Quote(v)
		if _, err := time.Parse(time.RFC3339, v); err == nil {
			kind = "time"
		}
	case json.Number:
		kind = "integer"
		if strings.Contains(v.String(), ".") {
			kind = "fraction"
		}
	case bool:
		kind = "bool"
	}
	out[at+" "+kind] = true
}

func fillSample(v reflect.Value, full bool, depth int) error {
	if depth > 12 {
		return fmt.Errorf("%s is nested in itself: teach fillSample to stop", v.Type())
	}
	if v.Type() == reflect.TypeFor[time.Time]() {
		if !full {
			return nil
		}
		v.Set(reflect.ValueOf(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)))
		return nil
	}
	if !full && !slices.Contains([]reflect.Kind{reflect.Struct, reflect.Slice}, v.Kind()) {
		return nil
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString("text")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1.5)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		return fillSample(v.Elem(), full, depth+1)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		return fillSample(v.Index(0), full, depth+1)
	case reflect.Array:
		for i := range v.Len() {
			if err := fillSample(v.Index(i), full, depth+1); err != nil {
				return err
			}
		}
	case reflect.Map:
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		if err := fillSample(k, full, depth+1); err != nil {
			return err
		}
		if err := fillSample(e, full, depth+1); err != nil {
			return err
		}
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(k, e)
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if !f.IsExported() || f.Tag.Get("json") == "-" {
				continue
			}
			if f.Type.Kind() == reflect.Slice && strings.Contains(f.Tag.Get("json"), "omitempty") {
				return fmt.Errorf("%s is a list that is left out when empty, and jq '.x[]' fails on that: drop omitempty", f.Name)
			}
			if err := fillSample(v.Field(i), full, depth+1); err != nil {
				return fmt.Errorf("%s: %w", f.Name, err)
			}
		}
	default:
		return fmt.Errorf("no sample for a %s", v.Type())
	}
	return nil
}
