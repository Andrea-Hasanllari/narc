//go:build linux

package doctor

// procRoot is where the kernel's tables are read from; tests point it at a
// fixture tree.
var procRoot = "/proc"
