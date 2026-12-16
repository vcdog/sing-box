//go:build xboard_snell_preview

package snell

import (
 "context"
 "net"
 "net/netip"
 "time"

 "github.com/sagernet/sing-box/adapter"
 "github.com/sagernet/sing-box/log"
 "github.com/sagernet/sing-box/option"
 shadowtls "github.com/sagernet/sing-shadowtls"
 "github.com/sagernet/sing/common/auth"
 M "github.com/sagernet/sing/common/metadata"
 N "github.com/sagernet/sing/common/network"
)

// One physical listener and transport registry. Outer handshakes count
// against the same admission bound as inner handshakes. The outer username
// is never used as an accounting identity. The only handshake target is
// an operator-owned TLS backend. Network mode changes the listener and
// authenticated egress policy, not the fixed unauthenticated relay target.
const outerIdentity="snell-shadowtls-preview"
type shadowTransport struct{
 owner *Inbound
 networkMode bool
 password string
 service *shadowtls.Service
}

func newShadowTransport(owner *Inbound,logger log.ContextLogger,opts option.SnellShadowTLSPreviewOptions)(*shadowTransport,error){
 w:=&shadowTransport{owner:owner,password:opts.Password,networkMode:opts.NetworkMode}
 handshakeServer:=M.ParseSocksaddrHostPort("127.0.0.1",opts.HandshakePort)
 handshakeDialer:=N.Dialer(N.SystemDialer)
 if opts.HandshakeServer!="" {
  handshakeServer=M.ParseSocksaddrHostPort(opts.HandshakeServer,443)
  handshakeDialer=newRemoteShadowHandshakeDialer(opts.HandshakeServer)
 }
 service,e:=shadowtls.NewService(shadowtls.ServiceConfig{
  Version:3,StrictMode:true,WildcardSNI:shadowtls.WildcardSNIOff,
  Users:[]shadowtls.User{{Name:outerIdentity,Password:opts.Password}},
  Handshake:shadowtls.HandshakeConfig{Server:handshakeServer,Dialer:handshakeDialer},
  Handler:w,Logger:logger,
 })
 if e!=nil{return nil,e};w.service=service;return w,nil
}

func(w *shadowTransport) allowsSource(addr netip.Addr) bool {
 return addr.Is4() && (addr.IsLoopback() || (w.networkMode && addr.IsGlobalUnicast()))
}

func(w *shadowTransport) accept(ctx context.Context,t *transport,meta adapter.InboundContext){
 // Bound both the TLS relay and first inner record; no admission
 // extension while unauthenticated. The inner authorize path clears
 // the read deadline only after independent PSK authentication.
 if e:=t.Conn.SetDeadline(time.Now().Add(15*time.Second));e!=nil{t.finish(e);return}
 e:=w.service.NewConnection(ctx,t,meta.Source,meta.Destination,t.finish)
 if e!=nil||!t.outerHandedOff.Load(){t.finish(e)}
}

// Use the actual outer verified stream for protocol I/O, but retain
// ownership of the original socket and callback in transport.finish.
type shadowInnerConn struct{
 net.Conn
 transport *transport
}
func(c *shadowInnerConn) Close()error{c.transport.finish(nil);return nil}

func(w *shadowTransport) NewConnectionEx(ctx context.Context,conn net.Conn,source,destination M.Socksaddr,onClose N.CloseHandlerFunc){
 t,ok:=ctx.Value(sessionKey{}).(*transport)
 outer,authenticated:=auth.UserFromContext[string](ctx)
 if !ok||t==nil||t.owner!=w.owner||!authenticated||outer!=outerIdentity||!w.owner.markOuterReady(t){
  N.CloseOnHandshakeFailure(conn,onClose,errRevoked);return
 }
 // Do not rearm the pre-authentication read deadline. Only release the
 // temporary write deadline after successful outer authentication.
 if e:=t.Conn.SetWriteDeadline(time.Time{});e!=nil{t.finish(e);return}
 if e:=w.owner.service.NewConnection(ctx,&shadowInnerConn{Conn:conn,transport:t},source,t.finish);e!=nil{t.finish(e)}
}
