//go:build xboard_snell_preview && linux

package snell

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func sampleTCPRetransmissions(conn net.Conn) (retransmitted, sampled bool) {
	syscallConn, ok := conn.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return false, false
	}
	rawConn, err := syscallConn.SyscallConn()
	if err != nil {
		return false, false
	}
	var info *unix.TCPInfo
	var socketErr error
	if err = rawConn.Control(func(fd uintptr) {
		info, socketErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || socketErr != nil || info == nil {
		return false, false
	}
	return info.Total_retrans > 0, true
}
