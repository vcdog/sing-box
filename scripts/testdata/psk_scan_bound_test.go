package multiuser

import (
	"errors"
	"testing"
	"time"
)

func TestXboardGlobalScanBound(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 4)
	done := make(chan error, 4)
	for i := 0; i < 4; i++ {
		a := New([][]byte{[]byte("synthetic")})
		go func() {
			_, _, err := a.Authenticate(func([]byte) bool {
				entered <- struct{}{}
				<-release
				return true
			})
			done <- err
		}()
	}
	defer close(release)
	for i := 0; i < 4; i++ {
		select {
		case <-entered:
		case <-time.After(3*time.Second): t.Fatal("scan did not start")
		}
	}
	a := New([][]byte{[]byte("synthetic")})
	_, _, err := a.Authenticate(func([]byte) bool {
		t.Error("capacity overflow entered expensive matcher")
		return true
	})
	if !errors.Is(err, errScanBusy) {
		t.Fatal("global limit was not enforced")
	}
}
