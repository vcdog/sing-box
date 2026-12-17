//go:build xboard_snell_preview && linux

package snell

import (
	"net"
	"testing"
)

func TestShadowTLSSamplesRealTCPInfo(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var server net.Conn
	select {
	case server = <-accepted:
	case err = <-acceptErr:
		t.Fatal(err)
	}
	defer server.Close()
	if _, sampled := sampleTCPRetransmissions(server); !sampled {
		t.Fatal("TCP_INFO unavailable for real accepted TCP socket")
	}
}
