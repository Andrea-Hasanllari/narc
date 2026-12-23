package db

import (
	"strings"
	"testing"
)

// F95: a replica that had disconnected was simply not in the list.
func TestIdleSlots(t *testing.T) {
	for _, tc := range []struct {
		name    string
		slot    IdleSlot
		standby bool
		flag    string // part of it; none: not flagged
		gaps    int
	}{
		{"a replica is gone", IdleSlot{Name: "b", Type: "physical", WALStatus: "reserved"}, false, "nothing is connected", 0},
		{"a client that may come back", IdleSlot{Name: "b", Type: "logical", WALStatus: "reserved"}, false, "", 1},
		{"a client gone for long", IdleSlot{Name: "b", Type: "logical", WALStatus: "extended"}, false, "max_wal_size", 0},
		{"about to be lost", IdleSlot{Name: "b", Type: "logical", WALStatus: "unreserved"}, false, "about to remove", 0},
		{"lost", IdleSlot{Name: "b", Type: "physical", WALStatus: "lost"}, false, "has lost", 0},
		{"a copy on a standby", IdleSlot{Name: "b", Type: "physical", WALStatus: "extended"}, true, "", 0},
	} {
		r := &Report{Engine: Postgres}
		r.addSlot(tc.slot, tc.standby)
		if len(r.IdleSlots) != 1 || len(r.NotChecked) != tc.gaps || (len(r.Flags) > 0) != (tc.flag != "") {
			t.Errorf("%s: flags %q, gaps %v", tc.name, r.Flags, r.NotChecked)
			continue
		}
		if tc.flag != "" && (!strings.Contains(r.Flags[0], tc.flag) || !strings.Contains(r.Remedy(r.Flags[0]), "pg_drop_replication_slot('b')")) {
			t.Errorf("%s: %q, remedy %q", tc.name, r.Flags[0], r.Remedy(r.Flags[0]))
		}
	}
}
