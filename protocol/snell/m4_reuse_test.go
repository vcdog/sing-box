//go:build xboard_snell_preview

package snell

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv6"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type m4ReuseDialer struct {
	N.Dialer
	count atomic.Int32
}

func (d *m4ReuseDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr)(net.Conn,error){
	c,err:=d.Dialer.DialContext(ctx,network,dest)
	if err==nil{d.count.Add(1)}
	return c,err
}

type m4ReuseClient interface{
	DialContext(context.Context,M.Socksaddr)(net.Conn,error)
	Close()error
}

type m4ReuseRouter struct{
	adapter.Router
	seen chan adapter.InboundContext
}

func(r *m4ReuseRouter)RouteConnectionEx(ctx context.Context,c net.Conn,m adapter.InboundContext,done N.CloseHandlerFunc){
	r.seen<-m
	go func(){
		_,err:=io.Copy(c,c)
		_ = c.Close()
		if done!=nil{done(err)}
	}()
}
func(r *m4ReuseRouter)RoutePacketConnectionEx(_ context.Context,c N.PacketConn,_ adapter.InboundContext,done N.CloseHandlerFunc){
	_ = c.Close();if done!=nil{done(net.ErrClosed)}
}

func TestM4ReusePhysicalTransportRevocation(t *testing.T){
	for _,tc:=range []struct{version int;mode,name string}{{5,"","v5"},{6,"default","v6-default"},{6,"unshaped","v6-unshaped"}}{
		t.Run(tc.name,func(t *testing.T){
			users:=m4Users(2)
			r:=&m4ReuseRouter{seen:make(chan adapter.InboundContext,16)}
			h,addr:=m4Listener(t,tc.version,tc.mode,users,r)
			dialer:=&m4ReuseDialer{Dialer:N.SystemDialer}
			var client m4ReuseClient
			var err error
			if tc.version==5{
				client,err=snellv4.NewClient(snellv4.ClientOptions{PSK:[]byte(users[0].PSK),Reuse:true,Dialer:dialer,Server:M.ParseSocksaddr(addr)})
			}else{
				mode,e:=snellv6.ParseMode(tc.mode)
				if e!=nil{t.Fatal(e)}
				client,err=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(users[0].PSK),Mode:mode,Reuse:true,Dialer:dialer,Server:M.ParseSocksaddr(addr)})
			}
			if err!=nil{t.Fatal(err)}
			defer client.Close()
			dest:=M.ParseSocksaddrHostPort("127.0.0.1",9)
			for i:=0;i<2;i++{
				ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
				c,e:=client.DialContext(ctx,dest)
				cancel()
				if e!=nil{t.Fatal(e)}
				_ = c.SetDeadline(time.Now().Add(5*time.Second))
				payload:=bytes.Repeat([]byte("ping"),128)
				if _,e=c.Write(payload);e!=nil{t.Fatal(e)}
				if e=N.CloseWrite(c);e!=nil{t.Fatal(e)}
				got,e:=io.ReadAll(c)
				if e!=nil||!bytes.Equal(got,payload){t.Fatalf("logical echo mismatch: %v",e)}
				if e=c.Close();e!=nil{t.Fatal(e)}
				select{case meta:=<-r.seen:if meta.User!=users[0].Name{t.Fatal("wrong reused identity")};case <-time.After(3*time.Second):t.Fatal("missing logical route")}
			}
			if dialer.count.Load()!=1{t.Fatalf("logical connections did not reuse one transport: %d",dialer.count.Load())}
			// The authenticated physical connection is idle in the pool. An
			// ACL update must remove it before a new logical request can route.
			h.mu.Lock()
			idle:=len(h.sessions)
			h.mu.Unlock()
			if idle!=1{t.Fatalf("expected one idle authenticated transport, got %d",idle)}
			if err=h.UpdateUsers(users[1:]);err!=nil{t.Fatal(err)}
			h.mu.Lock();remaining:=len(h.sessions);h.mu.Unlock()
			if remaining!=0{t.Fatal("revoked idle physical transport remained")}
			ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
			defer cancel()
			c,e:=client.DialContext(ctx,dest)
			if e==nil{
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3*time.Second))
				_,e=c.Write([]byte("blocked"))
				if e==nil{var b [1]byte;n,readErr:=c.Read(b[:]);if n!=0{t.Fatal("revoked reused connection returned data")};e=readErr}
			}
			if !m4Closed(e){t.Fatalf("reused credential not promptly rejected: %v",e)}
			select{case <-r.seen:t.Fatal("revoked user reached router");default:}
			if _,err=m4RoundTrip(addr,tc.version,tc.mode,users[1].PSK,[]byte("still-authorized"),false);err!=nil{t.Fatal(err)}
		})
	}
}
