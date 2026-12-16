package snell

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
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

var shadowPassword = regexp.MustCompile("^[a-f0-9]{64}$")

func validShadowHandshakeServer(server string) bool {
	if len(server) > 253 || server == "" || strings.ToLower(server) != server ||
		strings.HasSuffix(server, ".") || !strings.Contains(server, ".") {
		return false
	}
	hasLetter:=false
	for _, label := range strings.Split(server, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
			if char >= 'a' && char <= 'z' { hasLetter=true }
		}
	}
	return hasLetter
}

func validatePSKConfig(opts option.SnellInboundOptions) error {
	if !opts.RequireUsers || opts.MultiUserAuthentication != "psk" || opts.PSK != "" {
		return errors.New("snell: explicit independent PSK mode is required")
	}
	if opts.Version != 4 && opts.Version != 5 && opts.Version != 6 {
		return errors.New("snell: managed inbound requires version 4, 5 or 6")
	}
	if opts.Version != 6 && opts.Mode != "" && opts.Mode != "default" {
		return errors.New("snell: mode is only configurable for v6")
	}
	if opts.Version == 6 && opts.Mode != "" && opts.Mode != "default" && opts.Mode != "unshaped" {
		return errors.New("snell: invalid or unsafe managed mode")
	}
	if opts.Obfs != "" && (opts.Obfs != "http" || opts.Version == 6 || opts.ShadowTLS != nil) {
		return errors.New("snell: HTTP obfs requires v4 or v5 without ShadowTLS")
	}
	if opts.Version == 4 && opts.ShadowTLS != nil {
		return errors.New("snell: v4 ShadowTLS is not supported")
	}
	if len(opts.Users) == 0 {
		return errors.New("snell: no authorized users")
	}
	if p:=opts.ShadowTLS;p!=nil {
		if opts.Listen==nil || opts.ListenPort==0 || !shadowPassword.MatchString(p.Password) {
			return errors.New("snell: invalid ShadowTLS v3 listener or credentials")
		}
		if p.HandshakeServer!="" {
			if !p.NetworkMode || p.HandshakePort != 443 || !validShadowHandshakeServer(p.HandshakeServer) {
				return errors.New("snell: remote ShadowTLS handshake requires network mode and a lowercase DNS FQDN on port 443")
			}
		}else if p.HandshakePort<1024 || p.HandshakePort==opts.ListenPort {
			return errors.New("snell: invalid local ShadowTLS handshake backend")
		}
		ip:=opts.Listen.Build(netip.IPv4Unspecified())
		if p.NetworkMode {
			if !ip.Is4()||(!ip.IsUnspecified()&&(!ip.IsGlobalUnicast()||ip.IsLoopback())){
				return errors.New("snell: explicit normal-network IPv4 listener required")
			}
		}else if ip.String()!="127.0.0.1"{
			return errors.New("snell: local ShadowTLS fixture requires loopback")
		}
		for _,u:=range opts.Users { if u.PSK==p.Password { return errors.New("snell: outer and inner credential overlap") } }
	}
	_, err := validatePSKUsers(opts.Users)
	return err
}
