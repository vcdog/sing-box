//go:build xboard_snell_preview && !linux

package snell

import "net"

func sampleTCPRetransmissions(net.Conn) (retransmitted, sampled bool) {
	return false, false
}
