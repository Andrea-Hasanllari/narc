//go:build !linux

package scan

// openFileLimit is a cautious guess where narc doesn't ask the system.
func openFileLimit() int { return 256 }
