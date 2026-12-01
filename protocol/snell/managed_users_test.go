package snell

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func fixture() ManagedConfig {
	return ManagedConfig{
		Version: 6, Mode: "default", RequireUsers: true,
		ServerPSK: strings.Repeat("p", 64),
		Users: []ManagedUser{
			{Name: "user-a", UserKey: strings.Repeat("a", 64)},
			{Name: "user-b", UserKey: strings.Repeat("b", 64)},
		},
	}
}

func TestManagedInitialGuard(t *testing.T) {
	for _, version := range []int{5, 6} {
		c := fixture()
		c.Version = version
		if _, err := NewManagedUsers(c); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]func(*ManagedConfig){
		"empty": func(c *ManagedConfig) { c.Users = nil },
		"opt-out": func(c *ManagedConfig) { c.RequireUsers = false },
		"short psk": func(c *ManagedConfig) { c.ServerPSK = "short" },
		"unsupported version": func(c *ManagedConfig) { c.Version = 4 },
		"unsafe mode": func(c *ManagedConfig) { c.Mode = "unsafe-raw" },
		"missing identity": func(c *ManagedConfig) { c.Users[0].Name = "" },
		"duplicate identity": func(c *ManagedConfig) { c.Users[1].Name = c.Users[0].Name },
		"duplicate key": func(c *ManagedConfig) { c.Users[1].UserKey = c.Users[0].UserKey },
		"short key": func(c *ManagedConfig) { c.Users[0].UserKey = "short" },
		"shared key": func(c *ManagedConfig) { c.Users[0].UserKey = c.ServerPSK },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := fixture()
			change(&c)
			if _, err := NewManagedUsers(c); err == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
}

func TestManagedReplaceAndRevoke(t *testing.T) {
	c := fixture()
	m, err := NewManagedUsers(c)
	if err != nil { t.Fatal(err) }
	a, b := c.Users[0], c.Users[1]
	if _, ok := m.Lookup(c.ServerPSK); ok { t.Fatal("shared PSK authorized") }
	if err := m.Replace([]ManagedUser{b, a}); err != nil { t.Fatal(err) }
	if name, ok := m.Lookup(a.UserKey); !ok || name != a.Name { t.Fatal("reorder changed identity") }
	if err := m.Replace([]ManagedUser{a, a}); err == nil { t.Fatal("duplicate accepted") }
	if _, ok := m.Lookup(b.UserKey); !ok { t.Fatal("invalid update modified snapshot") }
	if err := m.Replace([]ManagedUser{a}); err != nil { t.Fatal(err) }
	if _, ok := m.Lookup(b.UserKey); ok { t.Fatal("removed credential authorized") }
	rotated := ManagedUser{Name: a.Name, UserKey: strings.Repeat("c", 64)}
	if err := m.Replace([]ManagedUser{rotated}); err != nil { t.Fatal(err) }
	if _, ok := m.Lookup(a.UserKey); ok { t.Fatal("rotated credential authorized") }
	if name, ok := m.Lookup(rotated.UserKey); !ok || name != a.Name { t.Fatal("rotated credential rejected") }
	if err := m.Replace(nil); err != nil { t.Fatal(err) }
	if _, ok := m.Lookup(rotated.UserKey); ok { t.Fatal("empty set authorized user") }
	if _, ok := m.Lookup(c.ServerPSK); ok { t.Fatal("empty set fell back to PSK") }
}

func TestManagedSnapshotIsolation(t *testing.T) {
	c := fixture()
	m, err := NewManagedUsers(c)
	if err != nil { t.Fatal(err) }
	key := c.Users[0].UserKey
	c.Users[0].Name = "mutated"
	s := m.Snapshot()
	s[0].Name = "mutated"
	if name, ok := m.Lookup(key); !ok || name != "user-a" {
		t.Fatal("caller changed published snapshot")
	}
}

func TestManagedConcurrentReplacement(t *testing.T) {
	c := fixture()
	m, err := NewManagedUsers(c)
	if err != nil { t.Fatal(err) }
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				for _, u := range c.Users {
					if name, ok := m.Lookup(u.UserKey); ok && name != u.Name {
						t.Error("credential attributed to wrong user")
					}
				}
				_ = m.Snapshot()
			}
		}()
	}
	for i := 0; i < 100; i++ {
		if err := m.Replace(nil); err != nil { t.Fatal(err) }
		if err := m.Replace(c.Users); err != nil { t.Fatal(err) }
	}
	wg.Wait()
}

func TestManagedTwoThousandUsers(t *testing.T) {
	c := fixture()
	c.Users = make([]ManagedUser, 2000)
	for i := range c.Users {
		c.Users[i] = ManagedUser{Name: fmt.Sprintf("user-%d", i), UserKey: fmt.Sprintf("%064x", i+1)}
	}
	m, err := NewManagedUsers(c)
	if err != nil { t.Fatal(err) }
	for _, u := range c.Users {
		if name, ok := m.Lookup(u.UserKey); !ok || name != u.Name {
			t.Fatal("incorrect user mapping")
		}
	}
}
