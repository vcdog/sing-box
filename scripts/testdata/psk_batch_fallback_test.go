package bufio

import (
	"errors"
	"os"
	"reflect"
	"testing"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

type xboardBatchSink struct {
	seen []string
	failAt int
}

func (w *xboardBatchSink) WritePacket(b *buf.Buffer, d M.Socksaddr) error {
	w.seen=append(w.seen,string(b.Bytes())+"@"+d.String())
	b.Release()
	if len(w.seen)==w.failAt{return errors.New("synthetic failure")}
	return nil
}

func xboardBatchBuffer(s string)*buf.Buffer {
	b:=buf.NewSize(len(s))
	_,_=b.Write([]byte(s))
	return b
}

func TestXboardLegacyBatchFallback(t *testing.T) {
	d:=M.ParseSocksaddr("127.0.0.1:9")
	w:=&xboardBatchSink{}
	batch:=NewPacketBatchWriter(w)
	bs:=[]*buf.Buffer{xboardBatchBuffer("a"),xboardBatchBuffer("b")}
	if err:=batch.WritePacketBatch(bs,[]M.Socksaddr{d,d});err!=nil{t.Fatal(err)}
	if !reflect.DeepEqual(w.seen,[]string{"a@"+d.String(),"b@"+d.String()}){t.Fatal("fallback changed payload or order")}
	w.seen=nil
	w.failAt=1
	bs=[]*buf.Buffer{xboardBatchBuffer("c"),xboardBatchBuffer("d")}
	if err:=batch.WritePacketBatch(bs,[]M.Socksaddr{d,d});err==nil||len(w.seen)!=1{t.Fatal("failed batch continued writing")}
	if bs[0].Len()!=0||bs[1].Len()!=0{t.Fatal("failed batch leaked buffers")}
	b:=xboardBatchBuffer("e")
	if err:=batch.WritePacketBatch([]*buf.Buffer{b},nil);!errors.Is(err,os.ErrInvalid)||b.Len()!=0{t.Fatal("invalid batch not released")}
}
