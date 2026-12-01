package snell

import (
	"fmt"
	"strings"
	"testing"
	"github.com/sagernet/sing-box/option"
)

func TestPSKConfigBounds(t *testing.T) {
	base := option.SnellInboundOptions{
		Version:6, MultiUserAuthentication:"psk", RequireUsers:true,
		Users:[]option.SnellUser{{Name:"a",PSK:strings.Repeat("a",64)},{Name:"b",PSK:strings.Repeat("b",64)}},
	}
	if err := validatePSKConfig(base); err != nil { t.Fatal(err) }
	for name, mutate := range map[string]func(*option.SnellInboundOptions){
		"missing mode":func(o *option.SnellInboundOptions){o.MultiUserAuthentication=""},
		"opt out":func(o *option.SnellInboundOptions){o.RequireUsers=false},
		"shared PSK":func(o *option.SnellInboundOptions){o.PSK=strings.Repeat("s",64)},
		"mixed":func(o *option.SnellInboundOptions){o.Users[0].UserKey=strings.Repeat("x",64)},
		"duplicate PSK":func(o *option.SnellInboundOptions){o.Users[1].PSK=o.Users[0].PSK},
		"duplicate identity":func(o *option.SnellInboundOptions){o.Users[1].Name=o.Users[0].Name},
		"short":func(o *option.SnellInboundOptions){o.Users[0].PSK="short"},
		"unsafe":func(o *option.SnellInboundOptions){o.Mode="unsafe-raw"},
		"empty":func(o *option.SnellInboundOptions){o.Users=nil},
		"version":func(o *option.SnellInboundOptions){o.Version=4},
	}{
		t.Run(name,func(t *testing.T){
			o:=base
			o.Users=append([]option.SnellUser(nil),base.Users...)
			mutate(&o)
			if err := validatePSKConfig(o); err == nil { t.Fatal("invalid configuration accepted") }
		})
	}
	users := make([]option.SnellUser,maxPSKUsers)
	for i:=range users { users[i]=option.SnellUser{Name:fmt.Sprintf("user-%d",i),PSK:fmt.Sprintf("%064x",i+1)} }
	base.Users=users
	if err:=validatePSKConfig(base); err!=nil { t.Fatal(err) }
	base.Users=append(users,option.SnellUser{Name:"extra",PSK:strings.Repeat("z",64)})
	if err:=validatePSKConfig(base); err==nil { t.Fatal("preview capacity exceeded") }
}
