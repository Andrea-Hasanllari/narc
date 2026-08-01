//go:build !linux

package nic

import (
	"context"
	"errors"
	"runtime"
)

// Interface counters come from sysfs, which is Linux-only. The equivalents
// elsewhere (macOS `netstat -i` / IOKit, Windows `Get-NetAdapterStatistics`)
// expose a different and much smaller set — notably no reliable late-collision
// counter, which is the signal the duplex-mismatch finding rests on. See
// PORTING.md.
//
// This fails loudly rather than returning an empty sample: a report with no
// interfaces and no findings reads as "the physical layer is fine", which is
// the one thing this package must never say by accident (PORTING.md rule 4).

const defaultRoot = ""

func Support() (bool, string) {
	return false, "interface counters need Linux sysfs (/sys/class/net); " +
		runtime.GOOS + " has no equivalent (see PORTING.md)"
}

var errUnsupported = errors.New("interface counters are not supported on " + runtime.GOOS + " (see PORTING.md)")

func Collect(Options) (Sample, error) { return Sample{}, errUnsupported }

func Run(context.Context, Options) (*Report, error) { return nil, errUnsupported }
