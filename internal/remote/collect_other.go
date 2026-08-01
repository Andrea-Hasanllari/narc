//go:build !linux

package remote

import (
	"context"
	"errors"
	"runtime"
)

// Remote collection is gated to Linux clients for the boundary reason described
// in collect_linux.go, not because the protocol needs it — the *target* is
// always Linux either way. It refuses loudly rather than returning an empty
// collection, which would read as "that host has nothing on it" (PORTING.md
// rule 4).

var errUnsupported = errors.New("remote collection is not supported on " +
	runtime.GOOS + " (see PORTING.md)")

func Collect(context.Context, Target, Options) (*Collection, error) {
	return nil, errUnsupported
}

func (c *Collection) BuildPosture() (*Posture, error) { return nil, errUnsupported }
