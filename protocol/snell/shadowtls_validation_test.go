package snell

import (
 "net/netip"
 "strings"
 "testing"

 "github.com/sagernet/sing-box/option"
 "github.com/sagernet/sing/common/json/badoption"
)
func TestShadowTLSPreviewValidation(t *testing.T){
 addr:=badoption.Addr(netip.MustParseAddr("127.0.0.1"))
 opts:=option.SnellInboundOptions{
  ListenOptions:option.ListenOptions{Listen:&addr,ListenPort:43210},
  Version:6,RequireUsers:true,MultiUserAuthentication:"psk",
  Users:[]option.SnellUser{{Name:"user",PSK:strings.Repeat("a",64)}},
  ShadowTLS:&option.SnellShadowTLSPreviewOptions{Password:strings.Repeat("b",64),HandshakePort:43211},
 }
 if e:=validatePSKConfig(opts);e!=nil{t.Fatal(e)}
 for _,bad:=range []func(*option.SnellInboundOptions){
  func(o *option.SnellInboundOptions){o.Listen=nil},
  func(o *option.SnellInboundOptions){a:=badoption.Addr(netip.MustParseAddr("0.0.0.0"));o.Listen=&a},
  func(o *option.SnellInboundOptions){o.ListenPort=0},
  func(o *option.SnellInboundOptions){o.ShadowTLS.HandshakePort=443},
  func(o *option.SnellInboundOptions){o.ShadowTLS.HandshakePort=o.ListenPort},
  func(o *option.SnellInboundOptions){o.ShadowTLS.Password=o.Users[0].PSK},
  func(o *option.SnellInboundOptions){o.ShadowTLS.Password="short"},
 }{
  copy:=opts;shadow:=*opts.ShadowTLS;copy.ShadowTLS=&shadow;bad(&copy)
  if validatePSKConfig(copy)==nil{t.Fatal("invalid wrapper accepted")}
 }
}

func TestShadowTLSManagedNetworkValidation(t *testing.T){
 addr:=badoption.Addr(netip.MustParseAddr("0.0.0.0"))
 opts:=option.SnellInboundOptions{
  ListenOptions:option.ListenOptions{Listen:&addr,ListenPort:43210},
  Version:6,RequireUsers:true,MultiUserAuthentication:"psk",
  Users:[]option.SnellUser{{Name:"user",PSK:strings.Repeat("a",64)}},
  ShadowTLS:&option.SnellShadowTLSPreviewOptions{Password:strings.Repeat("b",64),HandshakePort:43211,NetworkMode:true},
 }
 if e:=validatePSKConfig(opts);e!=nil{t.Fatal(e)}
 for _,v:=range []string{"127.0.0.1","::","224.1.1.1","169.254.1.1","::ffff:10.1.1.1"}{
  a:=badoption.Addr(netip.MustParseAddr(v));n:=opts;n.Listen=&a
  if validatePSKConfig(n)==nil{t.Fatal("invalid network listener accepted",v)}
 }
 for _,v:=range []string{"10.1.2.3","203.0.113.5"}{
  a:=badoption.Addr(netip.MustParseAddr(v));n:=opts;n.Listen=&a
  if e:=validatePSKConfig(n);e!=nil{t.Fatal("explicit network listener rejected",v,e)}
 }
 opts.ShadowTLS.NetworkMode=false
 if validatePSKConfig(opts)==nil{t.Fatal("network listener without explicit opt-in")}
}

func TestShadowTLSRemoteHandshakeValidation(t *testing.T){
 addr:=badoption.Addr(netip.MustParseAddr("0.0.0.0"))
 opts:=option.SnellInboundOptions{
  ListenOptions:option.ListenOptions{Listen:&addr,ListenPort:43210},
  Version:6,RequireUsers:true,MultiUserAuthentication:"psk",
  Users:[]option.SnellUser{{Name:"user",PSK:strings.Repeat("a",64)}},
  ShadowTLS:&option.SnellShadowTLSPreviewOptions{Password:strings.Repeat("b",64),HandshakePort:443,HandshakeServer:"tls.example.com",NetworkMode:true},
 }
 if e:=validatePSKConfig(opts);e!=nil{t.Fatal(e)}
 for _,bad:=range []func(*option.SnellInboundOptions){
  func(o *option.SnellInboundOptions){o.ShadowTLS.NetworkMode=false},
  func(o *option.SnellInboundOptions){o.ShadowTLS.HandshakePort=8443},
  func(o *option.SnellInboundOptions){o.ShadowTLS.HandshakeServer="TLS.example.com"},
  func(o *option.SnellInboundOptions){o.ShadowTLS.HandshakeServer="127.0.0.1"},
  func(o *option.SnellInboundOptions){o.ShadowTLS.HandshakeServer="1.2"},
  func(o *option.SnellInboundOptions){o.ShadowTLS.HandshakeServer="localhost"},
  func(o *option.SnellInboundOptions){o.ShadowTLS.HandshakeServer="bad_name.example"},
  func(o *option.SnellInboundOptions){o.ShadowTLS.HandshakeServer="-bad.example"},
  func(o *option.SnellInboundOptions){o.ShadowTLS.HandshakeServer="bad.example."},
 }{
  copy:=opts;shadow:=*opts.ShadowTLS;copy.ShadowTLS=&shadow;bad(&copy)
  if validatePSKConfig(copy)==nil{t.Fatal("invalid remote handshake backend accepted",copy.ShadowTLS.HandshakeServer)}
 }
}
