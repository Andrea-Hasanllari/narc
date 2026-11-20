//go:build !linux

package doctor

func kernelSynced() (synced, known bool) { return false, false }
