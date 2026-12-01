package network

import (
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// These interfaces are backported from SagerNet/sing 8badbba80825,
// common/network/vectorised.go. Keep existing v0.8.2 interfaces intact.
type VectorisedWriteCreator interface {
	CreateVectorisedWriter() (VectorisedWriter, bool)
}

type PacketBatchWriter interface {
	WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error
}

type PacketBatchWriteCreator interface {
	CreatePacketBatchWriter() (PacketBatchWriter, bool)
}
