package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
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

// F79: a standby that stopped replaying had an empty replica list and no flag.
func TestStandbyReportsItsOwnReplay(t *testing.T) {
	for _, tc := range []struct {
		name        string
		s           standby
		flags, gaps int
	}{
		{"caught up, quiet primary", standby{receiving: true, age: 3 * time.Hour}, 0, 0},
		{"paused", standby{receiving: true, paused: true}, 1, 0},
		{"far behind", standby{receiving: true, behind: 1 << 20, age: time.Hour}, 1, 0},
		{"cut off or restoring from an archive", standby{age: time.Hour}, 0, 1},
	} {
		r := &Report{}
		r.addStandby(tc.s, 30*time.Second)
		if len(r.Flags) != tc.flags || len(r.NotChecked) != tc.gaps {
			t.Errorf("%s: flags %q, gaps %v", tc.name, r.Flags, r.NotChecked)
		}
	}
}

// F87: a replica that had just caught up was flagged with the lag it used to have.
// One that never says what it replayed must not pass for one that caught up.
func TestReplicaLag(t *testing.T) {
	p := &pgCollector{opts: DefaultOptions()}
	for _, tc := range []struct {
		name        string
		behind      int64
		silent      bool
		flags, gaps int
	}{
		{"caught up", 0, false, 0, 0},
		{"still behind", 1, false, 1, 0},
		{"ahead by the time it is read", -1, false, 0, 0},
		{"has received everything, says no more", 0, true, 0, 1},
		{"has not received everything, says no more", 1, true, 1, 1},
	} {
		r := &Report{}
		r.addReplica(ReplicaState{App: "b", LagBytes: tc.behind}, 35*time.Second, tc.silent)
		p.flag(r)
		if len(r.Flags) != tc.flags || len(r.NotChecked) != tc.gaps || r.Replicas[0].LagBytes < 0 {
			t.Errorf("%s: flags %q, gaps %v, %+v", tc.name, r.Flags, r.NotChecked, r.Replicas[0])
		}
	}
}
