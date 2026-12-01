package network

import "github.com/sagernet/sing/common/buf"

// Backported from SagerNet/sing 8badbba80825, common/network/direct.go.
func (o ReadWaitOptions) NewBufferSize(bufferSize int) *buf.Buffer {
	bufferSize += o.FrontHeadroom + o.RearHeadroom
	buffer := buf.NewSize(bufferSize)
	if o.FrontHeadroom > 0 {
		buffer.Resize(o.FrontHeadroom, 0)
	}
	if o.RearHeadroom > 0 {
		buffer.Reserve(o.RearHeadroom)
	}
	return buffer
}
