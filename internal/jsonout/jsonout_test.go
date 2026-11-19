package jsonout

import (
	"encoding/json"
	"strings"
	"testing"
)

type inner struct {
	Flags []string `json:"flags"`
}

type report struct {
	Findings []inner         `json:"findings"`
	Nested   *inner          `json:"nested"`
	Rows     []inner         `json:"rows"`
	Raw      json.RawMessage `json:"raw,omitempty"`
	Blob     []byte          `json:"blob"`
	Missing  *inner          `json:"missing"`
}

func TestMarshalNeverWritesANullList(t *testing.T) {
	in := &report{Nested: &inner{}, Rows: []inner{{}, {Flags: []string{"x"}}}}
	b, err := Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, want := range []string{`"findings": []`, `"flags": []`, `"x"`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in:\n%s", want, got)
		}
	}
	// A nil pointer is a legitimately absent object and stays null; a nil byte
	// slice stays null too. Only lists are promised.
	if !strings.Contains(got, `"missing": null`) || !strings.Contains(got, `"blob": null`) {
		t.Errorf("non-list nils were rewritten:\n%s", got)
	}
	if strings.Count(got, "null") != 2 {
		t.Errorf("unexpected null in:\n%s", got)
	}
}

func TestMarshalAcceptsValuesAndBareSlices(t *testing.T) {
	if b, _ := Marshal(report{}); !strings.Contains(string(b), `"findings": []`) {
		t.Errorf("struct passed by value was not filled: %s", b)
	}
	var none []inner
	if b, _ := Marshal(none); string(b) != "[]" {
		t.Errorf("nil top-level slice = %s, want []", b)
	}
	if b, _ := Marshal([]inner{{}}); !strings.Contains(string(b), `"flags": []`) {
		t.Errorf("slice elements were not filled: %s", b)
	}
}
