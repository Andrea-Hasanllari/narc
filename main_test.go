package main

import (
	"strings"
	"testing"
)

// F39: a stamped version wins; an unstamped build never says plain "dev" when
// Go recorded the commit; a pseudo-version is not mistaken for a release.
func TestBuildVersion(t *testing.T) {
	if got := buildVersion("v1.2.3"); got != "v1.2.3" {
		t.Errorf("stamped: got %q", got)
	}
	// A test binary built from a clone carries vcs settings only sometimes,
	// so only the shape is asserted.
	if got := buildVersion("dev"); got != "dev" && !strings.HasPrefix(got, "dev-") && !strings.HasPrefix(got, "v") {
		t.Errorf("unstamped: got %q", got)
	}
	for v, want := range map[string]bool{
		"v0.0.0-20261127195410-6f51e3d43429":       true,
		"v0.0.0-20261127195410-6f51e3d43429+dirty": true,
		"v1.2.4-0.20261127195410-6f51e3d43429":     true,
		"v1.2.3":                                   false,
		"v1.2.3+dirty":                             false,
	} {
		if got := pseudoVersion.MatchString(v); got != want {
			t.Errorf("pseudoVersion(%q) = %v, want %v", v, got, want)
		}
	}
}
