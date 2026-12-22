package db

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestMyAccountIsQuotedForAGrant(t *testing.T) {
	for in, want := range map[string]string{
		"narc@%":       `'narc'@'%'`,
		"a@b@10.0.0.%": `'a@b'@'10.0.0.%'`,
		"o'brien@%":    `'o''brien'@'%'`,
		`back\slash@%`: `'back\\slash'@'%'`,
		"nohost":       `'nohost'`,
	} {
		if got := myAccount(in); got != want {
			t.Errorf("myAccount(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestBlindOnlyWhenSessionsAreHidden(t *testing.T) {
	r := &Report{NotChecked: []Gap{refused("replication", errors.New("denied"), "")}}
	if r.Blind() {
		t.Error("an unread replica list does not hide the sessions")
	}
	r.NotChecked = append(r.NotChecked, Gap{Blind: true})
	if !r.Blind() {
		t.Error("hidden sessions were not noticed")
	}
}

type fixedReport struct{ r *Report }

func (f fixedReport) Collect(context.Context) (*Report, error) { return f.r, nil }
func (f fixedReport) Close() error                             { return nil }

// The reason comes from the server, so it is cleaned like the rest (F69).
func TestGapsAreSafeToPrint(t *testing.T) {
	r, _ := plainCollector{fixedReport{&Report{NotChecked: []Gap{{What: "x", Why: "no \x1b]0;hi\x07", Fix: "\x1b[2J"}}}}}.Collect(context.Background())
	if strings.ContainsRune(r.NotChecked[0].String(), '\x1b') {
		t.Errorf("an escape sequence got through: %q", r.NotChecked[0])
	}
}
