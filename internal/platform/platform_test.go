package platform

import (
	"runtime"
	"testing"
)

// Every capability must carry a Name, a Detail explaining how it's provided or
// why it isn't, and an Impact saying what the user loses. A capability with an
// empty Impact is the silent-degradation bug this package exists to prevent.
func TestCapabilitiesAreSelfDescribing(t *testing.T) {
	caps := Capabilities()
	if len(caps) == 0 {
		t.Fatal("Capabilities() returned nothing")
	}
	seen := map[string]bool{}
	for _, c := range caps {
		if c.Name == "" {
			t.Errorf("capability with empty Name: %+v", c)
			continue
		}
		if seen[c.Name] {
			t.Errorf("duplicate capability name %q", c.Name)
		}
		seen[c.Name] = true
		if c.Detail == "" {
			t.Errorf("%s: empty Detail", c.Name)
		}
		if c.Impact == "" {
			t.Errorf("%s: empty Impact — a gap the user can't interpret", c.Name)
		}
	}
	for _, want := range []string{"icmp-raw", "mac-attribution", "socket-inspection", "service-version"} {
		if !seen[want] {
			t.Errorf("missing expected capability %q", want)
		}
	}
}

// The OS-gated capabilities must agree with the platform we actually built for.
func TestOSGatedCapabilitiesMatchGOOS(t *testing.T) {
	onLinux := runtime.GOOS == "linux"
	if Supported() != onLinux {
		t.Errorf("Supported() = %v on GOOS=%s", Supported(), runtime.GOOS)
	}
	for _, c := range Capabilities() {
		switch c.Name {
		case "mac-attribution", "socket-inspection":
			if c.Available != onLinux {
				t.Errorf("%s: Available = %v on GOOS=%s, want %v",
					c.Name, c.Available, runtime.GOOS, onLinux)
			}
		}
	}
}

func TestMissingIsSubsetOfUnavailable(t *testing.T) {
	missing := Missing()
	for _, c := range missing {
		if c.Available {
			t.Errorf("Missing() returned an available capability: %s", c.Name)
		}
	}
	var want int
	for _, c := range Capabilities() {
		if !c.Available {
			want++
		}
	}
	if len(missing) != want {
		t.Errorf("Missing() returned %d, want %d", len(missing), want)
	}
}
