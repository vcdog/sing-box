//go:build xboard_snell_preview

package snell

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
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
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type echoRouter struct {
	adapter.Router
	seen chan adapter.InboundContext
}

func (r *echoRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, m adapter.InboundContext, done N.CloseHandlerFunc) {
	r.seen <- m
	go func() {
		_, err := io.Copy(conn, conn)
		if done != nil { done(err) }
		_ = conn.Close()
	}()
}
func (r *echoRouter) RoutePacketConnectionEx(_ context.Context, conn N.PacketConn, m adapter.InboundContext, done N.CloseHandlerFunc) {
	_ = conn.Close()
	if done != nil { done(errors.New("UDP not tested by this fixture")) }
}

func TestNativeRegistryAndRevocation(t *testing.T) {
	for _, tc := range []struct{ version int; mode, name string }{
		{5,"","v5"}, {6,"default","v6-default"}, {6,"unshaped","v6-unshaped"},
	} {
		version, mode := tc.version, tc.mode
		t.Run(tc.name, func(t *testing.T) {
			a := option.SnellUser{Name:"uuid-a", PSK:strings.Repeat("a",64)}
			b := option.SnellUser{Name:"uuid-b", PSK:strings.Repeat("b",64)}
			c := option.SnellUser{Name:"uuid-c", PSK:strings.Repeat("c",64)}
			v6mode, err := snellv6.ParseMode(mode)
			if err != nil { t.Fatal(err) }
			r := &echoRouter{seen:make(chan adapter.InboundContext,16)}
			reg := inbound.NewRegistry()
			RegisterInbound(reg)
			opts := option.SnellInboundOptions{Version:version, MultiUserAuthentication:"psk", Mode:mode, RequireUsers:true, Users:[]option.SnellUser{a,b}}
			empty := opts
			empty.Users = nil
			if _, err := reg.Create(context.Background(),r,log.NewNOPFactory().Logger(),"test",TypeSnell,&empty); err == nil {
				t.Fatal("empty startup authorized")
			}
			raw, err := reg.Create(context.Background(),r,log.NewNOPFactory().Logger(),"test",TypeSnell,&opts)
			if err != nil { t.Fatal(err) }
			h := raw.(*Inbound)
			t.Cleanup(func(){ _ = h.Close() })
			if err = h.Start(adapter.StartStateStart); err != nil { t.Fatal(err) }
			addr := h.listener.TCPListener().Addr().String()
			dial := func(u option.SnellUser) (net.Conn,error) {
				t.Helper()
				var client snellproto.Method
				var err error
				if version == 5 {
					client,err = snellv4.NewClient(snellv4.ClientOptions{PSK:[]byte(u.PSK),ObfsMode:snellproto.ObfsModeNone})
				} else {
					client,err = snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(u.PSK),Mode:v6mode})
				}
				if err != nil { t.Fatal(err) }
				tcp,err := net.DialTimeout("tcp",addr,3*time.Second)
				if err != nil { t.Fatal(err) }
				t.Cleanup(func(){ _ = tcp.Close() })
				_ = tcp.SetDeadline(time.Now().Add(5*time.Second))
				return client.DialConn(tcp,M.ParseSocksaddrHostPort("127.0.0.1",9))
			}
			connect := func(u option.SnellUser) net.Conn {
				t.Helper()
				conn,err:=dial(u)
				if err!=nil { t.Fatal(err) }
				return conn
			}
			echo := func(conn net.Conn) {
				t.Helper()
				_ = conn.SetDeadline(time.Now().Add(5*time.Second))
				if _,err := conn.Write([]byte("ping")); err != nil { t.Fatal(err) }
				buf := make([]byte,4)
				if _,err := io.ReadFull(conn,buf); err != nil || string(buf)!="ping" { t.Fatalf("echo failed: %v",err) }
			}
			seen := func(name string) {
				t.Helper()
				select {
				case m := <-r.seen:
					if m.User != name || m.InboundType != TypeSnell || m.Network != N.NetworkTCP { t.Fatal("bad authenticated metadata") }
				case <-time.After(5*time.Second): t.Fatal("missing router metadata")
				}
			}
			requireClosed := func(err error) {
				t.Helper()
				if errors.Is(err,io.EOF)||errors.Is(err,net.ErrClosed)||errors.Is(err,syscall.ECONNRESET)||errors.Is(err,syscall.EPIPE)||errors.Is(err,io.ErrUnexpectedEOF) { return }
				t.Fatalf("expected explicit transport closure, got %v",err)
			}
			reject := func(conn net.Conn) {
				t.Helper()
				_ = conn.SetDeadline(time.Now().Add(3*time.Second))
				if _,err := conn.Write([]byte("ping")); err != nil { requireClosed(err);return }
				var buf [4]byte
				n,err := conn.Read(buf[:])
				if n != 0 || err == nil { t.Fatal("revoked transport forwarded payload") }
				requireClosed(err)
			}
			rejectNew := func(u option.SnellUser) {
				t.Helper()
				// Empty ACL may reset the TCP connection while the client is
				// still writing its initial encrypted request.
				conn,err:=dial(u)
				if err!=nil { requireClosed(err) }else{ reject(conn) }
				select {case <-r.seen:t.Fatal("rejected PSK reached router");default:}
			}
			ac,bc := connect(a),connect(b)
			echo(ac); seen(a.Name)
			echo(bc); seen(b.Name)
			rejectNew(option.SnellUser{Name:"unknown",PSK:strings.Repeat("z",64)})
			select { case <-r.seen: t.Fatal("unknown PSK reached router"); default: }
			if err = h.UpdateUsers([]option.SnellUser{a,a}); err == nil { t.Fatal("invalid update accepted") }
			echo(ac)
			if err = h.UpdateUsers([]option.SnellUser{b,c}); err != nil { t.Fatal(err) }
			reject(ac)
			rejectNew(a)
			echo(bc)
			cc := connect(c); echo(cc); seen(c.Name)
			oldC := c
			c.PSK = strings.Repeat("d",64)
			if err = h.UpdateUsers([]option.SnellUser{b,c}); err != nil { t.Fatal(err) }
			reject(cc)
			rejectNew(oldC)
			echo(bc)
			dc := connect(c); echo(dc); seen(c.Name)
			if err = h.UpdateUsers(nil); err != nil { t.Fatal(err) }
			reject(dc); reject(bc)
			rejectNew(a)
			if err = h.UpdateUsers([]option.SnellUser{a}); err != nil { t.Fatal(err) }
			echo(connect(a)); seen(a.Name)
			if h.listener.TCPListener().Addr().String() != addr { t.Fatal("listener was replaced") }
		})
	}
}
