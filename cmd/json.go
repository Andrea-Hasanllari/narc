package cmd

import (
	"bytes"
	"os"

	"github.com/Andrea-Hasanllari/narc/internal/jsonout"
)

// writeJSON is the one place a --json report leaves narc, and it holds the
// output to three promises a script can rely on:
//
//  1. An array is always an array. A list with nothing in it is `[]`, never
//     `null` and never a missing key, so `jq '.findings[]'` works on a healthy
//     host — which is the host most people run it on first. This used to be
//     honoured command by command, and `narc conns --json | jq '.flags[]'`
//     failed with "Cannot iterate over null" on exactly the machines with
//     nothing wrong.
//  2. An object says what it is: a top-level `"schema": "narc.<command>/<n>"`.
//     The number changes only when a key is removed or changes meaning; adding
//     keys does not bump it.
//  3. Two-space indentation and a trailing newline, as before.
//
// Commands whose output is a bare array (subnet, ot, timeline) keep that shape
// — wrapping them would break every existing `jq '.[]'` — so they carry no
// schema key. Stored documents that already have their own (baseline, bundle)
// keep theirs.
func writeJSON(name string, v any) error {
	b, err := jsonout.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > 1 && b[0] == '{' && !bytes.Contains(b, []byte("\n  \"schema\":")) {
		head := []byte("{\n  \"schema\": \"narc." + name + "/1\"")
		if bytes.Equal(b, []byte("{}")) {
			b = append(head, []byte("\n}")...)
		} else {
			b = append(append(head, ','), b[1:]...)
		}
	}
	b = append(b, '\n')
	_, err = os.Stdout.Write(b)
	return err
}
