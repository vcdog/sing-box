package snell

import (
	"errors"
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
	_, err := validatePSKUsers(opts.Users)
	return err
}
