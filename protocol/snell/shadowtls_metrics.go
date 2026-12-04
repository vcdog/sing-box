//go:build xboard_snell_preview

package snell

// Every count describes physical outer transports, not users, inner
// streams, billed bytes, grants or authentication identities. Accepted
// includes only sockets registered after the admission gate.
type shadowTLSCounters struct {
 accepted, completed, failed, canceled, rejected uint64
}

func(h *Inbound) markOuterReady(t *transport) bool {
 h.mu.Lock();defer h.mu.Unlock()
 if h.shadow==nil||h.closed||t.revoked||t.done.Load()||t.owner!=h{return false}
 if _,ok:=h.sessions[t];!ok||!t.outerHandedOff.CompareAndSwap(false,true){return false}
 h.outerStats.completed++
 return true
}

// ShadowTLSRuntimeMetrics is a coherent listener-local snapshot.
// No credential, user, address, SNI or arbitrary log text is exposed.
// Failure means admitted transport ended before verified handoff (including
// invalid handshake, EOF, timeout, fallback). Administrative revocation is
// counted separately; neither category proves a bad password specifically.
// Totals reset on listener restart, and must not be used for billing.
func(h *Inbound) ShadowTLSRuntimeMetrics()(active,pending,accepted,completed,failed,canceled,rejected uint64,ok bool){
 h.mu.Lock();defer h.mu.Unlock()
 if h.shadow==nil||!h.started||h.closed{return 0,0,0,0,0,0,0,false}
 active=uint64(len(h.sessions))
 for t:=range h.sessions{if !t.outerHandedOff.Load(){pending++}}
 c:=h.outerStats
 return active,pending,c.accepted,c.completed,c.failed,c.canceled,c.rejected,true
}
