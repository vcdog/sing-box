package bufio

import (
	"os"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Minimal backport of the sequential fallback from SagerNet/sing
// d096a164bc7f, common/bufio/packet_batch.go. Do not unwrap accounting
// wrappers or introduce syscall batching into the legacy runtime.
func NewPacketBatchWriter(writer N.PacketWriter) N.PacketBatchWriter {
	if creator, ok := writer.(N.PacketBatchWriteCreator); ok {
		if batch, created := creator.CreatePacketBatchWriter(); created {
			return batch
		}
	} else if batch, ok := writer.(N.PacketBatchWriter); ok {
		return batch
	}
	return &fallbackPacketBatchWriter{writer}
}

type fallbackPacketBatchWriter struct { writer N.PacketWriter }

func (w *fallbackPacketBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	for index, buffer := range buffers {
		err := w.writer.WritePacket(buffer, destinations[index])
		if err != nil {
			buffer.Release()
			buf.ReleaseMulti(buffers[index+1:])
			return err
		}
	}
	return nil
}
