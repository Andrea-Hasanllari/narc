package cmd

import (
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
	"strings"
	"testing"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/baseline"
	"github.com/Andrea-Hasanllari/narc/internal/bundle"
)

var update = flag.Bool("update", false, "write testdata/json from the current types")

// sample is the document with every field filled in, omitempty ones too, so
// that no key can hide by being empty.
func (d jsonDoc[T]) sample() ([]byte, error) {
	v := reflect.New(reflect.TypeFor[T]()).Elem()
	if err := fillSample(v, 0); err != nil {
		return nil, err
	}
	// The stored documents write their own schema.
	for name, schema := range map[string]string{"baseline": baseline.Schema, "bundle": bundle.Schema} {
		if d.name == name {
			v.FieldByName("Schema").SetString(schema)
		}
	}
	return d.encode(v.Interface().(T))
}

func (d jsonDoc[T]) label() string { return d.name }

type contractDoc interface {
	label() string
	sample() ([]byte, error)
}

var contract = []contractDoc{
	baselineListJSON, capsJSON, compareJSON, conflictsJSON, connsJSON, dbJSON, diffJSON, doctorJSON, driftJSON,
	logJSON, nicJSON, otJSON, pathJSON, snapshotsJSON, subnetJSON, timelineJSON, whyJSON, storedBaseline, bundleManifest,
}

var (
	storedBaseline = jsonDoc[baseline.Baseline]{"baseline", 1}
	bundleManifest = jsonDoc[bundle.Manifest]{"bundle", 1}
)

// TestJSONContract holds every --json document to the keys and types in
// testdata/json. A key that is gone, or has another type, breaks the scripts
// that read it and needs a new version number. A new key only needs
//
//	go test ./cmd -run TestJSONContract -update
//
// What it can't see is a key that keeps its name and type and changes meaning.
func TestJSONContract(t *testing.T) {
	for _, d := range contract {
		t.Run(d.label(), func(t *testing.T) {
			got, err := d.sample()
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join("testdata", "json", d.label()+".json")
			want, err := os.ReadFile(file)
			if err != nil && !(*update && os.IsNotExist(err)) {
				t.Fatal(err)
			}
			if len(want) > 0 {
				gone, added := compareShapes(t, want, got)
				// With a new version number the old keys may go.
				if len(gone) > 0 && (!*update || schemaOf(want) == schemaOf(got)) {
					t.Fatalf("this breaks scripts; put the keys back, or raise the document's version in json.go and run with -update:\n  %s",
						strings.Join(gone, "\n  "))
				}
				if len(added) > 0 && !*update {
					t.Fatalf("new, and not in %s; run with -update:\n  %s", file, strings.Join(added, "\n  "))
				}
			}
			if *update {
				if err := os.WriteFile(file, got, 0o644); err != nil {
					t.Fatal(err)
				}
			} else if string(want) != string(got) {
				t.Errorf("the keys are the same but %s is not what narc writes now; run with -update and read the diff", file)
			}
		})
	}
}

// Every document in json.go is in the contract, so a new one can't be forgotten.
func TestEveryJSONDocumentIsInTheContract(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "json.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, d := range contract {
		known[d.label()] = true
	}
	found := 0
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		ix, ok := lit.Type.(*ast.IndexExpr)
		if !ok || fmt.Sprint(ix.X) != "jsonDoc" {
			return true
		}
		found++
		if name := strings.Trim(lit.Elts[0].(*ast.BasicLit).Value, `"`); !known[name] {
			t.Errorf("%q is not in the contract list in json_test.go", name)
		}
		return true
	})
	if found == 0 {
		t.Error("no documents found in json.go: this test looks in the wrong place")
	}
}

func TestShapesTellABreakFromAnAddition(t *testing.T) {
	old := `{"a": 1, "list": [{"x": "s"}]}`
	for _, tc := range []struct{ now, gone, added string }{
		{`{"a": 2, "list": [{"x": "t"}]}`, "", ""},
		{`{"a": 1, "list": [{"x": "s", "y": true}]}`, "", ".list[].y bool"},
		{`{"a": 1, "list": [{}]}`, ".list[].x string", ""},
		{`{"a": "1", "list": [{"x": "s"}]}`, ".a number", ".a string"},
	} {
		gone, added := compareShapes(t, []byte(old), []byte(tc.now))
		if strings.Join(gone, ",") != tc.gone || strings.Join(added, ",") != tc.added {
			t.Errorf("%s: gone %q, added %q", tc.now, gone, added)
		}
	}
}

func compareShapes(t *testing.T, want, got []byte) (gone, added []string) {
	t.Helper()
	shape := func(b []byte) map[string]bool {
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		walkShape("", v, out)
		return out
	}
	w, g := shape(want), shape(got)
	for _, k := range slices.Sorted(maps.Keys(w)) {
		if !g[k] {
			gone = append(gone, k)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(g)) {
		if !w[k] {
			added = append(added, k)
		}
	}
	return gone, added
}

func walkShape(at string, v any, out map[string]bool) {
	switch v := v.(type) {
	case map[string]any:
		out[at+" object"] = true
		for k, e := range v {
			walkShape(at+"."+k, e, out)
		}
	case []any:
		out[at+" list"] = true
		for _, e := range v {
			walkShape(at+"[]", e, out)
		}
	case string:
		out[at+" string"] = true
	case float64:
		out[at+" number"] = true
	case bool:
		out[at+" bool"] = true
	default:
		out[at+" null"] = true
	}
}

func schemaOf(b []byte) string {
	var v struct {
		Schema string `json:"schema"`
	}
	_ = json.Unmarshal(b, &v) // a bare array has none, and so no version to raise
	return v.Schema
}

func fillSample(v reflect.Value, depth int) error {
	if depth > 12 {
		return fmt.Errorf("%s is nested in itself: teach fillSample to stop", v.Type())
	}
	if v.Type() == reflect.TypeFor[time.Time]() {
		v.Set(reflect.ValueOf(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)))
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
		return fillSample(v.Elem(), depth+1)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		return fillSample(v.Index(0), depth+1)
	case reflect.Array:
		for i := range v.Len() {
			if err := fillSample(v.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Map:
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		if err := fillSample(k, depth+1); err != nil {
			return err
		}
		if err := fillSample(e, depth+1); err != nil {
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
			if err := fillSample(v.Field(i), depth+1); err != nil {
				return fmt.Errorf("%s: %w", f.Name, err)
			}
		}
	default:
		return fmt.Errorf("no sample for a %s", v.Type())
	}
	return nil
}
