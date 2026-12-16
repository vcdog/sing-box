//go:build xboard_snell_preview

package snell

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestShadowTLSRemoteHandshakePinsResolvedTarget(t *testing.T) {
	var (
		lookupHost  string
		dialNetwork string
		dialAddress string
	)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	dialer := &remoteShadowHandshakeDialer{
		server: "tls.example.com",
		lookupNetIP: func(_ context.Context, network, host string) ([]netip.Addr, error) {
			if network != "ip" {
				t.Fatalf("unexpected lookup network: %s", network)
			}
			lookupHost = host
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		dialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			dialNetwork, dialAddress = network, address
			return client, nil
		},
	}
	conn, err := dialer.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddrHostPort("tls.example.com", 443))
	if err != nil {
		t.Fatal(err)
	}
	if conn != client || lookupHost != "tls.example.com" || dialNetwork != N.NetworkTCP || dialAddress != "93.184.216.34:443" {
		t.Fatalf("remote target was not pinned: lookup=%q network=%q address=%q", lookupHost, dialNetwork, dialAddress)
	}
}

func TestShadowTLSRemoteHandshakeRejectsSpecialAddresses(t *testing.T) {
	for _, address := range []string{
		"0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1",
		"192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
		"::", "::1", "::ffff:10.0.0.1", "64:ff9b::1", "100::1", "2001:db8::1",
		"fc00::1", "fe80::1", "ff02::1",
	} {
		t.Run(address, func(t *testing.T) {
			dialed := false
			dialer := &remoteShadowHandshakeDialer{
				server: "tls.example.com",
				lookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr(address)}, nil
				},
				dialContext: func(context.Context, string, string) (net.Conn, error) {
					dialed = true
					return nil, errors.New("unexpected dial")
				},
			}
			if _, err := dialer.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddrHostPort("tls.example.com", 443)); err == nil {
				t.Fatal("special address accepted")
			}
			if dialed {
				t.Fatal("special address reached dial")
			}
		})
	}
}

func TestShadowTLSRemoteHandshakeRejectsMixedResolution(t *testing.T) {
	dialed := false
	dialer := &remoteShadowHandshakeDialer{
		server: "tls.example.com",
		lookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")}, nil
		},
		dialContext: func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("unexpected dial")
		},
	}
	if _, err := dialer.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddrHostPort("tls.example.com", 443)); err == nil {
		t.Fatal("mixed public and private resolution accepted")
	}
	if dialed {
		t.Fatal("mixed resolution reached dial")
	}
}

func TestShadowTLSRemoteHandshakeRejectsChangedTargetAndUDP(t *testing.T) {
	lookedUp := false
	dialer := &remoteShadowHandshakeDialer{
		server: "tls.example.com",
		lookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
			lookedUp = true
			return nil, nil
		},
	}
	for _, test := range []struct {
		network string
		target  M.Socksaddr
	}{
		{N.NetworkUDP, M.ParseSocksaddrHostPort("tls.example.com", 443)},
		{N.NetworkTCP, M.ParseSocksaddrHostPort("peer-sni.example", 443)},
		{N.NetworkTCP, M.ParseSocksaddrHostPort("tls.example.com", 8443)},
	} {
		if _, err := dialer.DialContext(context.Background(), test.network, test.target); err == nil {
			t.Fatal("changed or non-TCP target accepted")
		}
	}
	if lookedUp {
		t.Fatal("invalid target reached DNS lookup")
	}
	if _, err := dialer.ListenPacket(context.Background(), M.Socksaddr{}); err == nil {
		t.Fatal("packet listener accepted")
	}
}
