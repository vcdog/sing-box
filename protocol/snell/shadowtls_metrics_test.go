//go:build xboard_snell_preview

package snell

import(
 "context"
 "net"
 "net/netip"
 "testing"
)

func TestShadowTLSSourcePolicy(t *testing.T) {
 for _,tc:=range []struct{ip string;lab,network bool}{
  {"127.0.0.1",true,true},{"192.0.2.8",false,true},{"10.0.0.7",false,true},
  {"0.0.0.0",false,false},{"224.1.2.3",false,false},{"::1",false,false},
 }{
  addr:=netip.MustParseAddr(tc.ip)
  if (&shadowTransport{}).allowsSource(addr)!=tc.lab ||
   (&shadowTransport{networkMode:true}).allowsSource(addr)!=tc.network {
   t.Fatal("unexpected ShadowTLS source policy",tc.ip)
  }
 }
}

func TestShadowTLSRuntimeLifecycle(t *testing.T){
 h:=&Inbound{started:true,shadow:&shadowTransport{},sessions:map[*transport]struct{}{}}
 open:=func()*transport{
  a,b:=net.Pipe();t.Cleanup(func(){a.Close();b.Close()})
  _,cancel:=context.WithCancel(context.Background())
  x:=&transport{Conn:a,owner:h,cancel:cancel,pending:true}
  h.mu.Lock();h.sessions[x]=struct{}{};h.pending++;h.outerStats.accepted++;h.mu.Unlock()
  return x
 }
 a,b,c:=open(),open(),open()
 if !h.markOuterReady(a)||h.markOuterReady(a){t.Fatal("handoff must be counted once")}
 b.finish(net.ErrClosed);b.finish(net.ErrClosed)
 h.mu.Lock();c.revoked=true;h.outerStats.rejected++;h.mu.Unlock()
 c.finish(net.ErrClosed)
 x,p,n,okN,f,stop,deny,ok:=h.ShadowTLSRuntimeMetrics()
 if !ok||x!=1||p!=0||n!=3||okN!=1||f!=1||stop!=1||deny!=1{t.Fatal("outer lifecycle mismatch",x,p,n,okN,f,stop,deny,ok)}
 a.finish(nil)
 x,p,n,okN,f,stop,deny,ok=h.ShadowTLSRuntimeMetrics()
 if !ok||x!=0||p!=0||n!=3||okN!=1||f!=1||stop!=1||deny!=1{t.Fatal("completion must not count again on close")}
 plain:=&Inbound{started:true}
 if _,_,_,_,_,_,_,ok=plain.ShadowTLSRuntimeMetrics();ok{t.Fatal("ordinary listener cannot report fabricated outer metrics")}
}
