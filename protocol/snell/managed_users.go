// Package snell contains the authorization foundation for the Xboard-managed
// Snell port. The protocol listener is deliberately not registered yet.
package snell

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
)

type ManagedUser struct {
	Name    string `json:"name"`
	UserKey string `json:"userkey"`
}

type ManagedConfig struct {
	Version      int
	ServerPSK    string
	Mode         string
	RequireUsers bool
	Users        []ManagedUser
}

type userSnapshot struct {
	byKey map[string]string
	users []ManagedUser
}

func validateUsers(psk string, users []ManagedUser) (*userSnapshot, error) {
	s := &userSnapshot{
		byKey: make(map[string]string, len(users)),
		users: append([]ManagedUser(nil), users...),
	}
	names := make(map[string]struct{}, len(users))
	for _, u := range s.users {
		if u.Name == "" || strings.TrimSpace(u.Name) != u.Name || len(u.Name) > 255 {
			return nil, errors.New("snell: invalid managed user identity")
		}
		if len(u.UserKey) < 32 || len(u.UserKey) > 255 || strings.TrimSpace(u.UserKey) != u.UserKey || u.UserKey == psk {
			return nil, errors.New("snell: invalid managed user key")
		}
		if _, exists := names[u.Name]; exists {
			return nil, errors.New("snell: duplicate managed user identity")
		}
		if _, exists := s.byKey[u.UserKey]; exists {
			return nil, errors.New("snell: duplicate managed user key")
		}
		names[u.Name] = struct{}{}
		s.byKey[u.UserKey] = u.Name
	}
	return s, nil
}

// ManagedUsers stores immutable authorization snapshots. It does not
// implement wire authentication or close active TCP/UDP sessions. A future
// inbound must use the authenticated identity, check current authorization,
// and explicitly revoke existing connections before acknowledging an update.
type ManagedUsers struct {
	psk string
	mu sync.Mutex
	current atomic.Pointer[userSnapshot]
}

// NewManagedUsers never constructs a single-user fallback. An empty initial
// authorization set is rejected; the caller must leave its listener disabled.
func NewManagedUsers(c ManagedConfig) (*ManagedUsers, error) {
	if !c.RequireUsers {
		return nil, errors.New("snell: managed authorization requires explicit opt-in")
	}
	if c.Version != 5 && c.Version != 6 {
		return nil, errors.New("snell: managed inbound requires version 5 or 6")
	}
	if len(c.ServerPSK) < 32 || len(c.ServerPSK) > 255 {
		return nil, errors.New("snell: managed inbound requires a 32-255 byte server PSK")
	}
	if c.Version == 6 && c.Mode != "" && c.Mode != "default" && c.Mode != "unshaped" {
		return nil, errors.New("snell: invalid or unsafe managed mode")
	}
	if c.Version == 5 && c.Mode != "" && c.Mode != "default" {
		return nil, errors.New("snell: mode is not supported for v5")
	}
	if len(c.Users) == 0 {
		return nil, errors.New("snell: no authorized users")
	}
	s, err := validateUsers(c.ServerPSK, c.Users)
	if err != nil {
		return nil, err
	}
	m := &ManagedUsers{psk: c.ServerPSK}
	m.current.Store(s)
	return m, nil
}

// Replace atomically installs a validated snapshot. Empty means deny every
// subsequent lookup, never fall back to the node PSK. Invalid updates leave
// the last valid snapshot unchanged. The controlling agent must separately
// enforce snapshot freshness and revocation of in-flight/established sessions.
func (m *ManagedUsers) Replace(users []ManagedUser) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := validateUsers(m.psk, users)
	if err != nil {
		return err
	}
	m.current.Store(s)
	return nil
}

// Lookup returns a stable identity, not a position in a changing user array.
// This must only be used within a verified wire authentication path.
func (m *ManagedUsers) Lookup(key string) (string, bool) {
	s := m.current.Load()
	if s == nil {
		return "", false
	}
	name, ok := s.byKey[key]
	return name, ok
}

// Snapshot returns a defensive copy for a future protocol adapter. It
// contains secrets, so callers must not log or expose it.
func (m *ManagedUsers) Snapshot() []ManagedUser {
	s := m.current.Load()
	if s == nil {
		return nil
	}
	return append([]ManagedUser(nil), s.users...)
}
