//go:build linux

package conns

import "testing"

func TestUnitName(t *testing.T) {
	cases := []struct{ path, want string }{
		{"/system.slice/systemd-resolved.service", "systemd-resolved.service"},
		{"/system.slice/system-cups.slice/cups.service", "cups.service"},
		{"/user.slice/user-1000.slice/user@1000.service/app.slice/narcleak.service", "narcleak.service"},
		{"/user.slice/user-1000.slice/user@1000.service/app.slice/app-code-8686.scope", "app-code-8686.scope"},
		{"/system.slice/sshd.socket", "sshd.socket"},
		// A slice is a container for units, not a unit you would act on.
		{"/user.slice/user-1000.slice", ""},
		{"/", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := unitName(tc.path); got != tc.want {
			t.Errorf("unitName(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

// The cgroup index has to agree with the kernel about what a cgroup id is: the
// inode of its directory. If that assumption ever breaks, every unit narc names
// is wrong, so it is checked against the real tree rather than a fixture.
func TestIndexCgroupsMatchesRealTree(t *testing.T) {
	if !cgroupSupported() {
		t.Skip("no cgroup v2 tree mounted")
	}
	idx := indexCgroups()
	if len(idx) == 0 {
		t.Fatal("indexed no cgroups on a host with cgroup v2")
	}
	// The root cgroup must be present and must map to the empty (root) path.
	var roots int
	for _, p := range idx {
		if p == "" {
			roots++
		}
	}
	if roots != 1 {
		t.Errorf("got %d cgroups mapping to the root path, want exactly 1", roots)
	}
}

// attributeUnits must not build the index when there is nothing to resolve —
// that is what keeps the /proc fallback path free of a cgroup-tree walk.
func TestAttributeUnitsSkipsWithoutCgroupIDs(t *testing.T) {
	socks := []Socket{{Proto: "tcp", Inode: 1}, {Proto: "tcp", Inode: 2}}
	attributeUnits(socks)
	for _, s := range socks {
		if s.Unit != "" || s.cgroupPath != "" {
			t.Errorf("unit attributed with no cgroup id: %+v", s)
		}
	}
}

// An id the tree doesn't contain is the normal in-a-container case, and must
// leave the socket unattributed rather than guessing.
func TestAttributeUnitsLeavesUnknownIDAlone(t *testing.T) {
	if !cgroupSupported() {
		t.Skip("no cgroup v2 tree mounted")
	}
	socks := []Socket{{Proto: "tcp", Inode: 1, cgroupID: 1 << 62}}
	attributeUnits(socks)
	if socks[0].Unit != "" {
		t.Errorf("named a unit for an unknown cgroup id: %q", socks[0].Unit)
	}
}

// F166: the name is printed inside a command that someone pastes as root.
func TestACgroupNameThatIsNoUnitIsNotPrinted(t *testing.T) {
	const user = "/user.slice/user-1000.slice/user@1000.service/app.slice/"
	for name, want := range map[string]string{
		"x;id>\x1b[2Jpwn;.service": "",
		"$(id).service":            "",
		"my app.service":           "",
		"app@1.service":            "systemctl --user restart app@1.service",
		`a\x2db.service`:           `systemctl --user restart 'a\x2db.service'`,
	} {
		if got := restartCommand(user+name, unitName(user+name)); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
}
