//go:build xboard_snell_preview

package snell

import(
 "context"
 "net"
 "testing"
)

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
