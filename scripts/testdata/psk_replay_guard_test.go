package snellv6

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestXboardReplayWindowAndCapacity(t *testing.T) {
	var g xboardReplayGuard
	now:=time.Now()
	window:=time.Minute
	check:=func(key,salt string,at time.Time)error{return g.checkAt([]byte(key),[]byte(salt),at,window,2)}
	if err:=check("a","salt-one",now);err!=nil{t.Fatal(err)}
	if err:=check("b","salt-one",now);err!=nil{t.Fatal("different credentials must not share salt identity")}
	if err:=check("a","salt-two",now);!errors.Is(err,errXboardReplayCapacity){t.Fatal("capacity not enforced")}
	if err:=check("a","salt-one",now.Add(window));!errors.Is(err,errXboardReplay){t.Fatal("previous generation not protected")}
	if err:=check("a","salt-two",now.Add(window));err!=nil{t.Fatal(err)}
	if err:=check("a","salt-one",now.Add(2*window));err!=nil{t.Fatal("expired generation not released")}
}

func TestXboardReplayConcurrentReservation(t *testing.T) {
	var g xboardReplayGuard
	var passed atomic.Int32
	var wg sync.WaitGroup
	now:=time.Now()
	for i:=0;i<32;i++{
		wg.Add(1)
		go func(){
			defer wg.Done()
			err:=g.checkAt([]byte("a"),[]byte("same"),now,time.Minute,64)
			if err==nil{passed.Add(1)}else if !errors.Is(err,errXboardReplay){t.Error(err)}
		}()
	}
	wg.Wait()
	if passed.Load()!=1{t.Fatalf("accepted %d copies",passed.Load())}
}
