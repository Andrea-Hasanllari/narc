//go:build linux

package conns

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Socket → service, without walking every fd on the box.
//
// The netlink reply carries INET_DIAG_CGROUP_ID (kernel 5.5+), and a cgroup v2
// id *is* the inode number of that cgroup's directory under /sys/fs/cgroup. So
// the mapping from socket to owning service is: index the cgroup tree by inode
// once, then look each socket up. On this laptop that tree is 145 directories;
// the fd walk it replaces is 200,000 fds on a busy server, and grows with load
// rather than with the number of services.
//
// This does not make finding ⑮ go away — a pid still needs the fd walk, because
// no netlink attribute carries one. What it does is answer the question the
// remedy line actually asks. "Restart the service" needs a unit name, and
// `systemctl restart <svc>` has been a literal placeholder in the output since
// the remedy catalog was written.

const cgroupRoot = "/sys/fs/cgroup"

// cgroupIndex maps cgroup v2 ids to their path relative to the cgroup root.
type cgroupIndex map[uint64]string

// indexCgroups walks the cgroup tree once, keying each directory by its inode.
//
// Errors are swallowed per-directory rather than aborting: an unreadable
// subtree costs the units underneath it, and reporting no unit is the same
// outcome narc had before this existed. A partial index is strictly better
// than none.
func indexCgroups() cgroupIndex {
	idx := cgroupIndex{}
	_ = filepath.WalkDir(cgroupRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == cgroupRoot {
				return err // no cgroup2 mount at all: stop, don't walk the FS
			}
			return fs.SkipDir
		}
		if !d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			idx[st.Ino] = strings.TrimPrefix(p, cgroupRoot)
		}
		return nil
	})
	return idx
}

// attributeUnits fills Unit on every socket whose cgroup narc can name. It is
// a no-op when no socket carries a cgroup id, which is the case on the /proc
// fallback path and on kernels older than 5.5 — so the index is never built
// for nothing.
func attributeUnits(socks []Socket) {
	need := false
	for _, s := range socks {
		if s.cgroupID != 0 {
			need = true
			break
		}
	}
	if !need {
		return
	}
	idx := indexCgroups()
	if len(idx) == 0 {
		return
	}
	for i := range socks {
		if socks[i].cgroupID == 0 {
			continue
		}
		path, ok := idx[socks[i].cgroupID]
		if !ok {
			// Normal inside a container: the socket's cgroup lives above the
			// namespace root and simply isn't visible here.
			continue
		}
		socks[i].cgroupPath = path
		socks[i].Unit = unitName(path)
	}
}

// unitName picks the most specific systemd unit on a cgroup path.
//
//	/system.slice/systemd-resolved.service          → systemd-resolved.service
//	/system.slice/system-cups.slice/cups.service    → cups.service
//	/user.slice/user-1000.slice/user@1000.service/app.slice/app-code-8686.scope
//	                                                → app-code-8686.scope
//
// The leaf is what identifies the workload; slices are containers for units,
// not units you would act on.
func unitName(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if strings.HasSuffix(parts[i], ".service") || strings.HasSuffix(parts[i], ".scope") ||
			strings.HasSuffix(parts[i], ".socket") || strings.HasSuffix(parts[i], ".mount") {
			if strings.ContainsFunc(parts[i], notInUnitName) {
				return ""
			}
			return parts[i]
		}
	}
	return ""
}

// notInUnitName is true for what systemd allows in no unit name. A user can make
// a cgroup with any name, and narc prints it inside a command to paste (F166).
func notInUnitName(c rune) bool {
	return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(`:-_.\@`, c))
}

// cgroupSupported reports whether a cgroup v2 tree is mounted where the unit
// lookup expects it. Measured, not assumed: a cgroup v1 host has the path but
// no unified hierarchy, and the ids would resolve to nothing.
func cgroupSupported() bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(cgroupRoot, &st); err != nil {
		return false
	}
	const cgroup2Magic = 0x63677270
	if st.Type == cgroup2Magic {
		return true
	}
	// A unified hierarchy can also be mounted at /sys/fs/cgroup/unified on a
	// hybrid host, but narc's ids come from the namespace it runs in; if the
	// root isn't cgroup2 the lookup can't be trusted.
	_, err := os.Stat(cgroupRoot + "/cgroup.controllers")
	return err == nil
}
