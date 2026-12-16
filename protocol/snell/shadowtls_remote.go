//go:build xboard_snell_preview

package snell

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const remoteShadowHandshakeTimeout = 15 * time.Second

var nonPublicShadowHandshakePrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func isPublicShadowHandshakeAddress(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() || !address.IsGlobalUnicast() {
		return false
	}
	for _, prefix := range nonPublicShadowHandshakePrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

type remoteShadowHandshakeDialer struct {
	server      string
	lookupNetIP func(context.Context, string, string) ([]netip.Addr, error)
	dialContext func(context.Context, string, string) (net.Conn, error)
}

func newRemoteShadowHandshakeDialer(server string) *remoteShadowHandshakeDialer {
	dialer := &net.Dialer{}
	return &remoteShadowHandshakeDialer{
		server:      server,
		lookupNetIP: net.DefaultResolver.LookupNetIP,
		dialContext: dialer.DialContext,
	}
}

func (d *remoteShadowHandshakeDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if network != N.NetworkTCP {
		return nil, errors.New("snell: remote ShadowTLS handshake is TCP only")
	}
	if destination.Fqdn != d.server || destination.Addr.IsValid() || destination.Port != 443 {
		return nil, errors.New("snell: remote ShadowTLS handshake target changed")
	}

	dialCtx, cancel := context.WithTimeout(ctx, remoteShadowHandshakeTimeout)
	defer cancel()
	addresses, err := d.lookupNetIP(dialCtx, "ip", d.server)
	if err != nil {
		return nil, fmt.Errorf("snell: remote ShadowTLS handshake lookup failed: %w", err)
	}
	if len(addresses) == 0 {
		return nil, errors.New("snell: remote ShadowTLS handshake lookup returned no addresses")
	}
	for _, address := range addresses {
		if !isPublicShadowHandshakeAddress(address) {
			return nil, errors.New("snell: remote ShadowTLS handshake resolved to a non-public address")
		}
	}

	var dialErr error
	for _, address := range addresses {
		conn, err := d.dialContext(dialCtx, N.NetworkTCP, net.JoinHostPort(address.Unmap().String(), "443"))
		if err == nil {
			return conn, nil
		}
		dialErr = errors.Join(dialErr, err)
	}
	return nil, fmt.Errorf("snell: remote ShadowTLS handshake dial failed: %w", dialErr)
}

func (d *remoteShadowHandshakeDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("snell: remote ShadowTLS handshake is TCP only")
}
