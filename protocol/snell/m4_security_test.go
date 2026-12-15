//go:build xboard_snell_preview

package snell

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	snellproto "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv6"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func m4Users(n int) []option.SnellUser {
	users:=make([]option.SnellUser,n)
	for i:=range users{users[i]=option.SnellUser{Name:fmt.Sprintf("test-%d",i),PSK:fmt.Sprintf("%064x",i+1)}}
	return users
}

func m4Listener(t *testing.T, version int, mode string, users []option.SnellUser, router adapter.Router) (*Inbound,string) {
	t.Helper()
	return m4ListenerWithObfs(t,version,mode,"",users,router)
}

func m4ListenerWithObfs(t *testing.T, version int, mode, obfs string, users []option.SnellUser, router adapter.Router) (*Inbound,string) {
	t.Helper()
	reg:=inbound.NewRegistry()
	RegisterInbound(reg)
	loopback:=badoption.Addr(netip.MustParseAddr("127.0.0.1"))
	opts:=option.SnellInboundOptions{
		ListenOptions:option.ListenOptions{Listen:&loopback},
		Version:version, Mode:mode, Obfs:obfs, MultiUserAuthentication:"psk",RequireUsers:true,Users:users,
	}
	obj,err:=reg.Create(context.Background(),router,log.NewNOPFactory().Logger(),"m4",TypeSnell,&opts)
	if err!=nil{t.Fatal(err)}
	h:=obj.(*Inbound)
	t.Cleanup(func(){_ = h.Close()})
	if err=h.Start(adapter.StartStateStart);err!=nil{t.Fatal(err)}
	return h,h.listener.TCPListener().Addr().String()
}

func m4Client(version int,mode,key string)(snellproto.Method,error){
	if version==5{return snellv4.NewClient(snellv4.ClientOptions{PSK:[]byte(key)})}
	m,err:=snellv6.ParseMode(mode)
	if err!=nil{return nil,err}
	return snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(key),Mode:m})
}

type m4RecordingConn struct{
	net.Conn
	sent bytes.Buffer
	fragment bool
}

func(c *m4RecordingConn)Write(p []byte)(int,error){
	if !c.fragment {
		n,e:=c.Conn.Write(p)
		_,_=c.sent.Write(p[:n])
		return n,e
	}
	// Split a legitimate encrypted record over small TCP writes.
	total:=0
	for len(p)>0{
		part:=min(7,len(p))
		n,e:=c.Conn.Write(p[:part])
		_,_=c.sent.Write(p[:n])
		total+=n
		if e!=nil{return total,e}
		if n==0{return total,io.ErrShortWrite}
		p=p[n:]
	}
	return total,nil
}

func m4RoundTrip(addr string, version int,mode,key string,payload []byte,fragment bool)([]byte,error){
	raw,err:=net.DialTimeout("tcp4",addr,3*time.Second)
	if err!=nil{return nil,err}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(12*time.Second))
	c:=&m4RecordingConn{Conn:raw,fragment:fragment}
	client,err:=m4Client(version,mode,key)
	if err!=nil{return nil,err}
	conn:=client.DialEarlyConn(c,M.ParseSocksaddrHostPort("127.0.0.1",9))
	n,err:=conn.Write(payload)
	if err!=nil{return nil,err}
	if n!=len(payload){return nil,io.ErrShortWrite}
	reply:=make([]byte,len(payload))
	if _,err=io.ReadFull(conn,reply);err!=nil{return nil,err}
	if !bytes.Equal(reply,payload){return nil,errors.New("payload mismatch")}
	return append([]byte(nil),c.sent.Bytes()...),nil
}

func m4Closed(err error)bool{
	return errors.Is(err,io.EOF)||errors.Is(err,io.ErrUnexpectedEOF)||errors.Is(err,net.ErrClosed)||errors.Is(err,syscall.ECONNRESET)||errors.Is(err,syscall.EPIPE)
}

func TestM4V6ReplayAndFragmentedHandshake(t *testing.T){
	for _,mode:=range []string{"default","unshaped"}{
		t.Run(mode,func(t *testing.T){
			users:=m4Users(32)
			r:=&echoRouter{seen:make(chan adapter.InboundContext,32)}
			h,addr:=m4Listener(t,6,mode,users,r)
			wire,err:=m4RoundTrip(addr,6,mode,users[0].PSK,bytes.Repeat([]byte("x"),512),true)
			if err!=nil{t.Fatal(err)}
			select{case m:=<-r.seen:if m.User!=users[0].Name{t.Fatal("wrong identity")};case <-time.After(3*time.Second):t.Fatal("missing route")}
			// Changing the authorization table must not clear replay state.
			if err=h.UpdateUsers(users[:31]);err!=nil{t.Fatal(err)}
			for i:=0;i<2;i++{
				raw,err:=net.DialTimeout("tcp4",addr,3*time.Second)
				if err!=nil{t.Fatal(err)}
				_ = raw.SetDeadline(time.Now().Add(5*time.Second))
				_,err=raw.Write(wire)
				if err==nil{var b [1]byte;n,e:=raw.Read(b[:]);if n!=0{t.Fatal("replayed handshake received a response")};err=e}
				_ = raw.Close()
				if !m4Closed(err){t.Fatalf("replay was not explicitly rejected: %v",err)}
				select{case <-r.seen:t.Fatal("replay routed");default:}
			}
			if _,err=m4RoundTrip(addr,6,mode,users[1].PSK,[]byte("z"),true);err!=nil{t.Fatalf("fresh short fragmented record failed: %v",err)}
		})
	}
}

func TestM4PendingHandshakeAdmission(t *testing.T){
	r:=&echoRouter{seen:make(chan adapter.InboundContext,4)}
	h,addr:=m4Listener(t,6,"default",m4Users(2),r)
	sockets:=make([]net.Conn,0,maxPendingHandshakes)
	defer func(){for _,c:=range sockets{_ = c.Close()}}()
	for i:=0;i<maxPendingHandshakes;i++{
		c,e:=net.DialTimeout("tcp4",addr,2*time.Second)
		if e!=nil{t.Fatal(e)}
		sockets=append(sockets,c)
	}
	deadline:=time.Now().Add(4*time.Second)
	for{
		h.mu.Lock();pending:=h.pending;h.mu.Unlock()
		if pending==maxPendingHandshakes{break}
		if time.Now().After(deadline){t.Fatalf("pending=%d",pending)}
		time.Sleep(time.Millisecond*10)
	}
	c,e:=net.DialTimeout("tcp4",addr,2*time.Second)
	if e!=nil{t.Fatal(e)}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2*time.Second))
	var b [1]byte
	if n,e:=c.Read(b[:]);n!=0||!m4Closed(e){t.Fatalf("overflow not explicitly closed: %d %v",n,e)}
	if err:=h.UpdateUsers(nil);err!=nil{t.Fatal(err)}
	for _,s:=range sockets{
		_ = s.SetDeadline(time.Now().Add(2*time.Second))
		if n,e:=s.Read(b[:]);n!=0||!m4Closed(e){t.Fatalf("pending transport survived deny-all: %v",e)}
	}
	h.mu.Lock();pending:=h.pending;h.mu.Unlock()
	if pending!=0{t.Fatal("pending slots leaked")}
	select{case <-r.seen:t.Fatal("incomplete request reached router");default:}
}

type m4BenchRouter struct{
	adapter.Router
	routed atomic.Int64
}

func(r *m4BenchRouter)RouteConnectionEx(_ context.Context,c net.Conn,_ adapter.InboundContext,done N.CloseHandlerFunc){
	r.routed.Add(1)
	go func(){_,err:=io.Copy(c,c);if done!=nil{done(err)};_ = c.Close()}()
}
func(r *m4BenchRouter)RoutePacketConnectionEx(_ context.Context,c N.PacketConn,_ adapter.InboundContext,done N.CloseHandlerFunc){
	_ = c.Close();if done!=nil{done(net.ErrClosed)}
}

// This is a bounded pilot, not a sustained production benchmark. Each
// sample performs a fresh native TCP handshake; varying valid keys avoids
// a hot-key-only workload. Negative samples use a full unmatched request.
func TestM4PSKHandshakeMatrix(t *testing.T){
	if testing.Short(){t.Skip("performance pilot")}
	const samples=24
	for _,version:=range []int{5,6}{
		modes:=[]string{""};if version==6{modes=[]string{"default","unshaped"}}
		for _,mode:=range modes{
			for _,size:=range []int{500,1000,2000}{
				t.Run(fmt.Sprintf("v%d/%s/%d",version,mode,size),func(t *testing.T){
					users:=m4Users(size)
					r:=&m4BenchRouter{}
					_,addr:=m4Listener(t,version,mode,users,r)
					for _,valid:=range []bool{true,false}{
						latencies:=make([]time.Duration,0,samples)
						var before,after runtime.MemStats
						runtime.ReadMemStats(&before)
						start:=time.Now()
						for i:=0;i<samples;i++{
							key:=strings.Repeat("f",64)
							if valid{key=users[(i*size/samples+size/2)%size].PSK}
							begin:=time.Now()
							_,err:=m4RoundTrip(addr,version,mode,key,bytes.Repeat([]byte("x"),512),false)
							if valid&&err!=nil{t.Fatalf("valid handshake failed: %v",err)}
							if !valid&&!m4Closed(err){t.Fatalf("invalid handshake not closed: %v",err)}
							latencies=append(latencies,time.Since(begin))
						}
						elapsed:=time.Since(start)
						runtime.ReadMemStats(&after)
						sort.Slice(latencies,func(i,j int)bool{return latencies[i]<latencies[j]})
						t.Logf("M4_PERF version=%d mode=%q users=%d valid=%t samples=%d concurrency=1 p50=%s p95=%s max=%s handshakes_per_second=%.2f alloc_bytes=%d heap_after_bytes=%d",
							version,mode,size,valid,samples,latencies[11],latencies[22],latencies[23],float64(samples)/elapsed.Seconds(),after.TotalAlloc-before.TotalAlloc,after.HeapAlloc)
					}
					if r.routed.Load()!=samples{t.Fatalf("unexpected routed count %d",r.routed.Load())}
				})
			}
		}
	}
}
