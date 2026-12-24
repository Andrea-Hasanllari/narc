//go:build !linux

package why

import "net"

// readArrived needs Linux's tcp_info. Without it a blackhole is one of two causes.
func readArrived(net.Conn) arrived { return arrived{} }
