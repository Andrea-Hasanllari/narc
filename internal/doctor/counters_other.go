//go:build !linux

package doctor

// procRoot is empty off Linux: the counter checks skip rather than read a
// relative path that happens to share a name with a kernel table.
var procRoot = ""
