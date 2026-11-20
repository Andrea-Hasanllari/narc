//go:build !linux

package wifi

// Read fails loudly off Linux (PORTING.md rule 4): an empty Link would read as
// "no signal problem".
func Read(string) (Link, error) { return Link{}, ErrUnsupported }

// Wireless finds nothing off Linux.
func Wireless() []string { return nil }
