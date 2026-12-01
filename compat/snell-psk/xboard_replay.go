package snellv6

import (
	"crypto/sha256"
	"errors"
	"sync"
	"time"
)

var errXboardReplay = errors.New("snell: first-record salt replay")
var errXboardReplayCapacity = errors.New("snell: replay cache capacity exhausted")

// Two fixed-duration generations; retain entries for one to two windows.
// The cache belongs to the multi-service, not an authorization snapshot.
// Fail closed at capacity rather than silently evict still-live entries.
// Process restart and expiry lose history; this is not permanent replay protection.
type xboardReplayGuard struct {
	mu sync.Mutex
	start time.Time
	current, previous map[[32]byte]struct{}
}

const xboardReplayWindow = 5*time.Minute
const xboardReplayCapacity = 65536

func (g *xboardReplayGuard) check(psk,salt []byte) error {
	return g.checkAt(psk,salt,time.Now(),xboardReplayWindow,xboardReplayCapacity)
}

func (g *xboardReplayGuard) checkAt(psk,salt []byte,now time.Time,window time.Duration,capacity int) error {
	// The salt length is fixed by the authenticated v6 profile. Store only
	// the digest, never the PSK or raw captured handshake.
	hash:=sha256.New()
	_,_=hash.Write(salt)
	_,_=hash.Write(psk)
	var key [32]byte
	hash.Sum(key[:0])
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.current==nil || now.Sub(g.start)>=2*window {
		g.current=make(map[[32]byte]struct{})
		g.previous=nil
		g.start=now
	}else if now.Sub(g.start)>=window {
		g.previous=g.current
		g.current=make(map[[32]byte]struct{})
		g.start=g.start.Add(window)
	}
	if _,ok:=g.current[key];ok{return errXboardReplay}
	if _,ok:=g.previous[key];ok{return errXboardReplay}
	if len(g.current)>=capacity{return errXboardReplayCapacity}
	g.current[key]=struct{}{}
	return nil
}
