package remote

import (
	"io"
	"io/fs"
	"sort"
	"strings"
	"time"
)

// mapFS is an fs.FS over the flat path→bytes map a remote collection produces.
//
// It exists so a collector does not have to care where its input came from:
// `nic` walks /sys/class/net the same way whether that is this machine's sysfs
// or a map of files that arrived over SSH ten seconds ago. Directories are
// synthesised from the paths present, because the remote side sends files and
// never says "this is a directory".
//
// fs.FS paths are slash-separated and unrooted, so the leading "/" of an
// absolute path is stripped: "/sys/class/net/eth0/type" is opened as
// "sys/class/net/eth0/type", exactly as it would be under os.DirFS("/").
type mapFS map[string][]byte

func clean(name string) string { return strings.TrimPrefix(name, "/") }

func (m mapFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if b, ok := m["/"+name]; ok {
		return &mapFile{name: path(name), data: b}, nil
	}
	// Not a file; it may still be a directory implied by the paths present.
	if entries, ok := m.dir(name); ok {
		return &mapDir{name: path(name), entries: entries}, nil
	}
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

// ReadDir lets fs.ReadDir and fs.WalkDir work without opening the directory.
func (m mapFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, ok := m.dir(name)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	return entries, nil
}

func (m mapFS) ReadFile(name string) ([]byte, error) {
	if b, ok := m["/"+clean(name)]; ok {
		return append([]byte(nil), b...), nil
	}
	return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrNotExist}
}

func (m mapFS) Stat(name string) (fs.FileInfo, error) {
	if b, ok := m["/"+clean(name)]; ok {
		return fileInfo{name: path(name), size: int64(len(b))}, nil
	}
	if _, ok := m.dir(name); ok {
		return fileInfo{name: path(name), dir: true}, nil
	}
	return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
}

// dir synthesises one directory's entries from the flat key set. A path is a
// directory if any key sits beneath it.
func (m mapFS) dir(name string) ([]fs.DirEntry, bool) {
	prefix := "/"
	if name != "." && name != "" {
		prefix = "/" + clean(name) + "/"
	}
	seen := map[string]bool{}
	var out []fs.DirEntry
	for k, v := range m {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := k[len(prefix):]
		if rest == "" {
			continue
		}
		if i := strings.Index(rest, "/"); i >= 0 {
			child := rest[:i]
			if child != "" && !seen[child] {
				seen[child] = true
				out = append(out, dirEntry{n: child, dir: true})
			}
			continue
		}
		if !seen[rest] {
			seen[rest] = true
			out = append(out, dirEntry{n: rest, size: int64(len(v))})
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, true
}

func path(name string) string {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		return name[i+1:]
	}
	return name
}

// ---- the small fs.File / fs.DirEntry / fs.FileInfo implementations --------

type mapFile struct {
	name string
	data []byte
	off  int
}

func (f *mapFile) Stat() (fs.FileInfo, error) {
	return fileInfo{name: f.name, size: int64(len(f.data))}, nil
}
func (f *mapFile) Read(p []byte) (int, error) {
	if f.off >= len(f.data) {
		return 0, io.EOF
	}
	n := copy(p, f.data[f.off:])
	f.off += n
	return n, nil
}
func (f *mapFile) Close() error { return nil }

type mapDir struct {
	name    string
	entries []fs.DirEntry
	off     int
}

func (d *mapDir) Stat() (fs.FileInfo, error) { return fileInfo{name: d.name, dir: true}, nil }
func (d *mapDir) Read([]byte) (int, error)   { return 0, fs.ErrInvalid }
func (d *mapDir) Close() error               { return nil }
func (d *mapDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if n <= 0 {
		out := d.entries[d.off:]
		d.off = len(d.entries)
		return out, nil
	}
	if d.off >= len(d.entries) {
		return nil, io.EOF
	}
	end := min(d.off+n, len(d.entries))
	out := d.entries[d.off:end]
	d.off = end
	return out, nil
}

type dirEntry struct {
	n    string
	dir  bool
	size int64
}

func (e dirEntry) Name() string { return e.n }
func (e dirEntry) IsDir() bool  { return e.dir }
func (e dirEntry) Type() fs.FileMode {
	if e.dir {
		return fs.ModeDir
	}
	return 0
}
func (e dirEntry) Info() (fs.FileInfo, error) {
	return fileInfo{name: e.n, dir: e.dir, size: e.size}, nil
}

type fileInfo struct {
	name string
	size int64
	dir  bool
}

func (i fileInfo) Name() string { return i.name }
func (i fileInfo) Size() int64  { return i.size }
func (i fileInfo) Mode() fs.FileMode {
	if i.dir {
		return fs.ModeDir | 0o555
	}
	return 0o444
}
func (i fileInfo) ModTime() time.Time { return time.Time{} }
func (i fileInfo) IsDir() bool        { return i.dir }
func (i fileInfo) Sys() any           { return nil }
