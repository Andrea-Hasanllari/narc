package why

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// readArrived asks the kernel what TCP has received on a connection.
//
// Rcv_ooopack alone is no proof of loss: it also counts the segments that only
// overtook each other, and jitter made a stuck service "an MTU blackhole". A
// hole that is still open holds memory while there is nothing left to read.
func readArrived(c net.Conn) (a arrived) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return a
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return a
	}
	_ = raw.Control(func(fd uintptr) { // a closed connection leaves the zero value: nothing seen
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			return
		}
		a.largest = int(info.Rcv_mss)
		unread, err := unix.IoctlGetInt(int(fd), unix.SIOCINQ)
		if err != nil {
			return
		}
		// The first number of SO_MEMINFO is the memory that received data takes.
		held, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MEMINFO)
		a.hole = err == nil && info.Rcv_ooopack > 0 && unread == 0 && held > 0
	})
	return a
}
