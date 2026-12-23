package cmd

import (
	"bytes"
	"fmt"
	"os"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/baseline"
	"github.com/Andrea-Hasanllari/narc/internal/conflict"
	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/db"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/jsonout"
	"github.com/Andrea-Hasanllari/narc/internal/nic"
	"github.com/Andrea-Hasanllari/narc/internal/otprobe"
	"github.com/Andrea-Hasanllari/narc/internal/path"
	"github.com/Andrea-Hasanllari/narc/internal/platform"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/snapshot"
	"github.com/Andrea-Hasanllari/narc/internal/why"
)

// jsonDoc is one document narc prints as --json: its name, its version and,
// through T, the type it is made from. Every --json report leaves narc through one
// of these (the files in a bundle do not), and they hold the output to three promises a script can rely on:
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
//  3. Two-space indentation and a trailing newline.
//
// Commands whose output is a bare array (subnet, ot, timeline, log, baseline
// list) keep that shape
// — wrapping them would break every existing `jq '.[]'` — so they carry no
// schema key. Stored documents that already have their own (baseline, bundle)
// keep theirs.
//
// The second promise is held by TestJSONContract, which compares every document
// below with its files in testdata/json.
type jsonDoc[T any] struct {
	name    string
	version int
}

var (
	baselineJSON     = jsonDoc[*baseline.Baseline]{"baseline", 1}
	baselineListJSON = jsonDoc[[]baseline.Entry]{"baseline.list", 1}
	capsJSON         = jsonDoc[capsReport]{"caps", 1}
	compareJSON      = jsonDoc[*baseline.Report]{"compare", 1}
	conflictsJSON    = jsonDoc[*conflict.Report]{"conflicts", 1}
	connsJSON        = jsonDoc[*conns.Report]{"conns", 1}
	dbJSON           = jsonDoc[*db.Report]{"db", 1}
	diffJSON         = jsonDoc[diffReport]{"diff", 1}
	doctorJSON       = jsonDoc[*doctor.Report]{"doctor", 1}
	driftJSON        = jsonDoc[*baseline.Report]{"drift", 1}
	logJSON          = jsonDoc[[]logEntry]{"log", 1}
	nicJSON          = jsonDoc[*nic.Report]{"nic", 1}
	otJSON           = jsonDoc[[]*otprobe.Result]{"ot", 1}
	pathJSON         = jsonDoc[*path.Report]{"path", 1}
	snapshotsJSON    = jsonDoc[snapshotsReport]{"snapshots", 1}
	subnetJSON       = jsonDoc[[]scan.Host]{"subnet", 1}
	timelineJSON     = jsonDoc[[]Event]{"timeline", 1}
	whyJSON          = jsonDoc[*why.Report]{"why", 1}
)

type capsReport struct {
	Arch         string                `json:"arch"`
	Capabilities []platform.Capability `json:"capabilities"`
	OS           string                `json:"os"`
	SupportedOS  bool                  `json:"supported_os"`
}

type diffReport struct {
	CIDR    string           `json:"cidr"`
	From    time.Time        `json:"from"`
	To      time.Time        `json:"to"`
	New     int              `json:"new"`
	Gone    int              `json:"gone"`
	Changed int              `json:"changed"`
	Deltas  []snapshot.Delta `json:"deltas"`
}

type logEntry struct {
	Time    time.Time        `json:"time"`
	Hosts   int              `json:"hosts"`
	New     int              `json:"new"`
	Gone    int              `json:"gone"`
	Changed int              `json:"changed"`
	First   bool             `json:"first,omitempty"` // nothing older to compare against
	Deltas  []snapshot.Delta `json:"deltas"`
	Err     string           `json:"err,omitempty"`
}

type snapshotsReport struct {
	Dir       string           `json:"dir"`
	Snapshots []snapshot.Entry `json:"snapshots"`
	Bytes     int64            `json:"total_bytes"`
}

func (d jsonDoc[T]) schema() string { return fmt.Sprintf("narc.%s/%d", d.name, d.version) }

func (d jsonDoc[T]) encode(v T) ([]byte, error) {
	b, err := jsonout.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(b) > 1 && b[0] == '{' && !bytes.Contains(b, []byte("\n  \"schema\":")) {
		head := []byte("{\n  \"schema\": \"" + d.schema() + "\"")
		if bytes.Equal(b, []byte("{}")) {
			b = append(head, []byte("\n}")...)
		} else {
			b = append(append(head, ','), b[1:]...)
		}
	}
	return append(b, '\n'), nil
}

func (d jsonDoc[T]) write(v T) error {
	b, err := d.encode(v)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(b)
	return err
}
