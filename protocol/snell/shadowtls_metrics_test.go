//go:build xboard_snell_preview

package snell

import(
 "context"
 "errors"
 "io"
 "net"
 "net/netip"
 "testing"
 "time"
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

type timeoutError struct{}
func(timeoutError)Error()string{return "timeout"}
func(timeoutError)Timeout()bool{return true}
func(timeoutError)Temporary()bool{return true}

func TestShadowTLSQualityLifecycle(t *testing.T){
 h:=&Inbound{started:true,shadow:&shadowTransport{},sessions:map[*transport]struct{}{}}
 open:=func(handedOff bool)*transport{
  a,b:=net.Pipe();t.Cleanup(func(){a.Close();b.Close()})
  _,cancel:=context.WithCancel(context.Background())
  x:=&transport{Conn:a,owner:h,cancel:cancel,admittedAt:time.Now().Add(-time.Millisecond),pending:true}
  h.mu.Lock();h.sessions[x]=struct{}{};h.pending++;incrementMetric(&h.outerStats.accepted);h.mu.Unlock()
  if handedOff&&!h.markOuterReady(x){t.Fatal("handoff failed")}
  return x
 }
 open(false).finish(timeoutError{})
 open(false).finish(io.EOF)
 open(false).finish(errors.New("unverified outer protocol"))
 open(true).finish(context.DeadlineExceeded)
 open(true).finish(nil)
 open(true).finish(errors.New("rejected inner protocol"))
 maintained:=open(true);h.mu.Lock();maintained.revoked=true;h.mu.Unlock();maintained.finish(errors.New("maintenance"))
 v,ok:=h.ShadowTLSRuntimeMetricsV2()
 if !ok||v.Active!=0||v.Pending!=0||v.Accepted!=7||v.Completed!=4||v.Failed!=3||v.Canceled!=0||v.Rejected!=0{t.Fatal("base quality lifecycle mismatch",v,ok)}
 if v.HandshakeUSTotal<4000||v.OuterTimeout!=1||v.OuterDisconnect!=1||v.OuterUnverified!=1||
  v.InnerTimeout!=1||v.InnerDisconnect!=1||v.InnerRejected!=1||v.TCPSampled!=0||v.TCPRetransmitted!=0{
  t.Fatal("quality lifecycle mismatch",v)
 }
}

func TestShadowTLSMetricSaturation(t *testing.T){
 c:=shadowTLSCounters{failed:maxJSONMetric}
 c.quality.outerUnverified=maxJSONMetric
 c.recordOuterFailure(errors.New("ignored at cap"))
 addMetric(&c.quality.handshakeUSTotal,maxJSONMetric)
 incrementMetric(&c.quality.handshakeUSTotal)
 if c.failed!=maxJSONMetric||c.quality.outerUnverified!=maxJSONMetric||c.quality.handshakeUSTotal!=maxJSONMetric{t.Fatal("metrics exceeded JSON integer range")}
}
