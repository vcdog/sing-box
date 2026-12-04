package snell

import (
	"errors"
	"net/netip"
	"regexp"
	"github.com/sagernet/sing-box/option"
)

// Development admission bounds, not production sizing recommendations.
const (
	maxPSKUsers = 2000
	maxPendingHandshakes = 32
)

func validatePSKUsers(users []option.SnellUser) (*userSnapshot, error) {
	if len(users) > maxPSKUsers {
		return nil, errors.New("snell: preview user limit exceeded")
	}
	managed := make([]ManagedUser, len(users))
	for i, user := range users {
		if user.UserKey != "" {
			return nil, errors.New("snell: UserKey is forbidden in PSK mode")
		}
		managed[i] = ManagedUser{Name: user.Name, UserKey: user.PSK}
	}
	return validateUsers("", managed)
}

var shadowPassword = regexp.MustCompile(`^[a-f0-9]{64}package snell

import (
	"errors"
	"net/netip"
	"regexp"
	"github.com/sagernet/sing-box/option"
)

// Development admission bounds, not production sizing recommendations.
const (
	maxPSKUsers = 2000
	maxPendingHandshakes = 32
)

func validatePSKUsers(users []option.SnellUser) (*userSnapshot, error) {
	if len(users) > maxPSKUsers {
		return nil, errors.New("snell: preview user limit exceeded")
	}
	managed := make([]ManagedUser, len(users))
	for i, user := range users {
		if user.UserKey != "" {
			return nil, errors.New("snell: UserKey is forbidden in PSK mode")
		}
		managed[i] = ManagedUser{Name: user.Name, UserKey: user.PSK}
	}
	return validateUsers("", managed)
}

)

func validatePSKConfig(opts option.SnellInboundOptions) error {
	if !opts.RequireUsers || opts.MultiUserAuthentication != "psk" || opts.PSK != "" {
		return errors.New("snell: explicit independent PSK mode is required")
	}
	if opts.Version != 5 && opts.Version != 6 {
		return errors.New("snell: managed inbound requires version 5 or 6")
	}
	if opts.Version == 5 && opts.Mode != "" && opts.Mode != "default" {
		return errors.New("snell: mode is only configurable for v6")
	}
	if opts.Version == 6 && opts.Mode != "" && opts.Mode != "default" && opts.Mode != "unshaped" {
		return errors.New("snell: invalid or unsafe managed mode")
	}
	if len(opts.Users) == 0 {
		return errors.New("snell: no authorized users")
	}
	if p:=opts.ShadowTLS;p!=nil {
		if opts.Listen==nil || opts.Listen.Build(netip.IPv4Unspecified()).String()!="127.0.0.1" ||
			opts.ListenPort==0 || p.HandshakePort<1024 || p.HandshakePort==opts.ListenPort || !shadowPassword.MatchString(p.Password) {
			return errors.New("snell: invalid restricted ShadowTLS v3 loopback transport")
		}
		for _,u:=range opts.Users { if u.PSK==p.Password { return errors.New("snell: outer and inner credential overlap") } }
	}
	_, err := validatePSKUsers(opts.Users)
	return err
}
