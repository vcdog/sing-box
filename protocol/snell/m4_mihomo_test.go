//go:build xboard_snell_preview

package snell

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"golang.org/x/net/proxy"
)

func m4StartMihomo(t *testing.T,binary,server string,userPSK string,version int,mode string)string{
	t.Helper()
	return m4StartMihomoWithObfs(t,binary,server,userPSK,version,mode,"")
}

func m4StartMihomoWithObfs(t *testing.T,binary,server string,userPSK string,version int,mode,obfs string)string{
	t.Helper()
	probe,err:=net.Listen("tcp4","127.0.0.1:0")
	if err!=nil{t.Fatal(err)}
	port:=probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	host,sport,err:=net.SplitHostPort(server)
	if err!=nil{t.Fatal(err)}
	var serverPort int
	if _,err=fmt.Sscanf(sport,"%d",&serverPort);err!=nil{t.Fatal(err)}
	outbound:=map[string]any{"name":"SNELL-M4","type":"snell","server":host,"port":serverPort,"psk":userPSK,"version":version,"udp":false,"reuse":false}
	if version==6{outbound["mode"]=mode}
	if obfs!=""{outbound["obfs-opts"]=map[string]any{"mode":obfs,"host":"fixture.example"}}
	cfg:=map[string]any{"socks-port":port,"allow-lan":false,"bind-address":"127.0.0.1","mode":"rule","log-level":"warning","dns":map[string]any{"enable":false},"ipv6":false,"proxies":[]any{outbound},"rules":[]string{"MATCH,SNELL-M4"}}
	data,err:=json.Marshal(cfg)
	if err!=nil{t.Fatal(err)}
	dir:=t.TempDir()
	path:=filepath.Join(dir,"config.yaml")
	if err=os.WriteFile(path,data,0600);err!=nil{t.Fatal(err)}
	ctx,cancel:=context.WithCancel(context.Background())
	logPath:=filepath.Join(dir,"client.log")
	f,err:=os.Create(logPath)
	if err!=nil{cancel();t.Fatal(err)}
	cmd:=exec.CommandContext(ctx,binary,"-d",dir,"-f",path)
	cmd.Stdout,cmd.Stderr=f,f
	if err=cmd.Start();err!=nil{cancel();f.Close();t.Fatal(err)}
	done:=make(chan error,1)
	go func(){done<-cmd.Wait();close(done)}()
	t.Cleanup(func(){cancel();<-done;_ = f.Close()})
	addr:=net.JoinHostPort("127.0.0.1",fmt.Sprint(port))
	deadline:=time.Now().Add(8*time.Second)
	for{
		c,e:=net.DialTimeout("tcp4",addr,200*time.Millisecond)
		if e==nil{_ = c.Close();return addr}
		select{case e:=<-done:
			logs,_:=os.ReadFile(logPath)
			t.Fatalf("Mihomo exited before SOCKS listener: %v %s",e,logs)
		default:}
		if time.Now().After(deadline){logs,_:=os.ReadFile(logPath);t.Fatalf("Mihomo listener not ready: %s",logs)}
		time.Sleep(50*time.Millisecond)
	}
}

func m4MihomoEcho(socksAddr string,payload []byte)error{
	d,err:=proxy.SOCKS5("tcp",socksAddr,nil,&net.Dialer{Timeout:3*time.Second})
	if err!=nil{return err}
	ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
	defer cancel()
	c,err:=d.(proxy.ContextDialer).DialContext(ctx,"tcp","127.0.0.1:9")
	if err!=nil{return err}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5*time.Second))
	if _,err=c.Write(payload);err!=nil{return err}
	out:=make([]byte,len(payload))
	if _,err=io.ReadFull(c,out);err!=nil{return err}
	if !bytes.Equal(out,payload){return errors.New("Mihomo echo mismatch")}
	return nil
}

func TestM4RealMihomoClient(t *testing.T){
	binary:=os.Getenv("XB_MIHOMO_BINARY")
	if binary==""{t.Skip("requires verified external Mihomo binary")}
	if _,err:=os.Stat(binary);err!=nil{t.Fatal(err)}
	for _,tc:=range []struct{version int;mode,name string}{{5,"","v5"},{6,"default","v6-default"},{6,"unshaped","v6-unshaped"}}{
		t.Run(tc.name,func(t *testing.T){
			users:=m4Users(2)
			r:=&echoRouter{seen:make(chan adapter.InboundContext,16)}
			h,addr:=m4Listener(t,tc.version,tc.mode,users,r)
			a:=m4StartMihomo(t,binary,addr,users[0].PSK,tc.version,tc.mode)
			b:=m4StartMihomo(t,binary,addr,users[1].PSK,tc.version,tc.mode)
			payload:=bytes.Repeat([]byte("mihomo-independent-psk"),32)
			positive:=func(socks,name string){
				t.Helper()
				if err:=m4MihomoEcho(socks,payload);err!=nil{t.Fatal(err)}
				select{case m:=<-r.seen:if m.User!=name{t.Fatal("wrong authenticated identity")};case <-time.After(3*time.Second):t.Fatal("Mihomo bypassed Snell")}
			}
			positive(a,users[0].Name)
			positive(b,users[1].Name)
			if err:=h.UpdateUsers(users[1:]);err!=nil{t.Fatal(err)}
			err:=m4MihomoEcho(a,payload)
			if err==nil{t.Fatal("revoked client still forwarded")}
			var ne net.Error
			if errors.As(err,&ne)&&ne.Timeout(){t.Fatal("revoked Mihomo timed out rather than closing")}
			select{case <-r.seen:t.Fatal("revoked client reached router");default:}
			positive(b,users[1].Name)
		})
	}
}
