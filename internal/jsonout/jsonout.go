// Package jsonout holds the one rule every JSON document narc writes obeys: a
// list is always a list. See Marshal.
package jsonout

import (
	"encoding/json"
	"reflect"
)

// Marshal is json.MarshalIndent with nil slices written as `[]` rather than
// `null`.
//
// The difference is invisible to a person and fatal to a script: `jq '.x[]'`
// iterates an empty array and errors on null. A healthy host is the one with
// the empty lists, so a report that nulls them fails precisely where nothing is
// wrong. Callers pair this with not marking list fields `omitempty`, so the key
// is always there as well.
func Marshal(v any) ([]byte, error) {
	if v == nil {
		return []byte("null"), nil
	}
	// Work on an addressable copy, so a value passed by value can be filled in
	// and the caller's own data is never touched through a top-level struct.
	p := reflect.New(reflect.TypeOf(v))
	p.Elem().Set(reflect.ValueOf(v))
	fill(p.Elem())
	return json.MarshalIndent(p.Interface(), "", "  ")
}

// fill replaces every nil slice reachable from v with an empty one. Byte slices
// are left alone: they marshal as strings, and an empty json.RawMessage is not
// valid JSON at all.
func fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			fill(v.Elem())
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.CanSet() {
				fill(f)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		if v.IsNil() {
			if v.CanSet() {
				v.Set(reflect.MakeSlice(v.Type(), 0, 0))
			}
			return
		}
		for i := 0; i < v.Len(); i++ {
			fill(v.Index(i))
		}
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			fill(v.Index(i))
		}
	}
}
