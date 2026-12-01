package snell

import (
	"bytes"
	"errors"
	"testing"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

type vectorFixture struct {
	created int
	fallback int
	output bytes.Buffer
	allow bool
}

func (f *vectorFixture) CreateVectorisedWriter() (N.VectorisedWriter, bool) {
	f.created++
	if !f.allow {
		return nil, false
	}
	return vectorSink{f}, true
}

// If dispatch skips the creator or bypasses an explicit refusal, fail.
func (f *vectorFixture) WriteVectorised(buffers []*buf.Buffer) error {
	f.fallback++
	buf.ReleaseMulti(buffers)
	return errors.New("incorrect direct writer fallback")
}

type vectorSink struct{ f *vectorFixture }

func (w vectorSink) WriteVectorised(buffers []*buf.Buffer) error {
	defer buf.ReleaseMulti(buffers)
	for _, b := range buffers {
		if _, err := w.f.output.Write(b.Bytes()); err != nil {
			return err
		}
	}
	return nil
}

func TestLegacyVectorisedCreator(t *testing.T) {
	f := &vectorFixture{allow: true}
	w, ok := bufio.CreateVectorisedWriter(f)
	if !ok || w == nil {
		t.Fatal("creator not selected")
	}
	if err := w.WriteVectorised([]*buf.Buffer{buf.As([]byte("pi")), buf.As([]byte("ng"))}); err != nil {
		t.Fatal(err)
	}
	if f.output.String() != "ping" || f.created != 1 || f.fallback != 0 {
		t.Fatal("creator dispatch did not preserve vectorised payload")
	}
	f.allow = false
	if w, ok = bufio.CreateVectorisedWriter(f); ok || w != nil || f.created != 2 || f.fallback != 0 {
		t.Fatal("creator refusal was bypassed")
	}
}
