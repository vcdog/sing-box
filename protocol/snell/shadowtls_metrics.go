//go:build xboard_snell_preview

package snell

import (
	"context"
	"errors"
	"io"
	"net"
	"time"
)

const maxJSONMetric = uint64(1<<53 - 1)

// Every count describes physical outer transports, not users, inner
// streams, billed bytes, grants or authentication identities. Accepted
// includes only sockets registered after the admission gate.
type shadowTLSCounters struct {
	accepted, completed, failed, canceled, rejected uint64
	quality                                         shadowTLSQualityCounters
}

type shadowTLSQualityCounters struct {
	handshakeUSTotal uint64
	outerTimeout     uint64
	outerDisconnect  uint64
	outerUnverified  uint64
	innerTimeout     uint64
	innerDisconnect  uint64
	innerRejected    uint64
	tcpSampled       uint64
	tcpRetransmitted uint64
}

func incrementMetric(value *uint64) {
	if *value < maxJSONMetric {
		*value++
	}
}

func addMetric(value *uint64, delta uint64) {
	if delta >= maxJSONMetric-*value {
		*value = maxJSONMetric
		return
	}
	*value += delta
}

type shadowTLSFailureClass uint8

const (
	shadowTLSFailureUnverified shadowTLSFailureClass = iota
	shadowTLSFailureTimeout
	shadowTLSFailureDisconnect
)

// Failure classes are intentionally transport-level. They do not imply a
// guessed outer password or inner PSK.
func classifyShadowTLSFailure(err error) shadowTLSFailureClass {
	if errors.Is(err, context.DeadlineExceeded) {
		return shadowTLSFailureTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return shadowTLSFailureTimeout
	}
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
		return shadowTLSFailureDisconnect
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return shadowTLSFailureDisconnect
	}
	return shadowTLSFailureUnverified
}

func (c *shadowTLSCounters) recordOuterFailure(err error) {
	// Keep the reason sum exactly equal to failed even at the JSON integer cap.
	if c.failed == maxJSONMetric {
		return
	}
	incrementMetric(&c.failed)
	if err == nil {
		// A clean return without verified handoff is a fallback/unverified
		// outcome, not evidence of a credential mismatch.
		incrementMetric(&c.quality.outerUnverified)
		return
	}
	switch classifyShadowTLSFailure(err) {
	case shadowTLSFailureTimeout:
		incrementMetric(&c.quality.outerTimeout)
	case shadowTLSFailureDisconnect:
		incrementMetric(&c.quality.outerDisconnect)
	default:
		incrementMetric(&c.quality.outerUnverified)
	}
}

func (c *shadowTLSCounters) recordInnerFailure(err error) {
	innerTotal := c.quality.innerTimeout + c.quality.innerDisconnect + c.quality.innerRejected
	if innerTotal >= c.completed {
		return
	}
	switch classifyShadowTLSFailure(err) {
	case shadowTLSFailureTimeout:
		incrementMetric(&c.quality.innerTimeout)
	case shadowTLSFailureDisconnect:
		incrementMetric(&c.quality.innerDisconnect)
	default:
		incrementMetric(&c.quality.innerRejected)
	}
}

func (h *Inbound) markOuterReady(t *transport) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.shadow == nil || h.closed || t.revoked || t.done.Load() || t.owner != h {
		return false
	}
	if _, ok := h.sessions[t]; !ok || !t.outerHandedOff.CompareAndSwap(false, true) {
		return false
	}
	incrementMetric(&h.outerStats.completed)
	elapsed := time.Since(t.admittedAt)
	if elapsed > 0 {
		addMetric(&h.outerStats.quality.handshakeUSTotal, uint64(elapsed/time.Microsecond))
	}
	return true
}

// ShadowTLSRuntimeMetrics is a coherent listener-local snapshot.
// No credential, user, address, SNI or arbitrary log text is exposed.
// Failure means admitted transport ended before verified handoff (including
// invalid handshake, EOF, timeout, fallback). Administrative revocation is
// counted separately; neither category proves a bad password specifically.
// Totals reset on listener restart, and must not be used for billing.
func (h *Inbound) ShadowTLSRuntimeMetrics() (active, pending, accepted, completed, failed, canceled, rejected uint64, ok bool) {
	v, ok := h.ShadowTLSRuntimeMetricsV2()
	return v.Active, v.Pending, v.Accepted, v.Completed, v.Failed, v.Canceled, v.Rejected, ok
}

// Keep the optional method structurally compatible across the independently
// released core and node without importing a new symbol from older cores.
type shadowRuntimeSnapshot = struct {
	Active, Pending, Accepted, Completed, Failed, Canceled, Rejected           uint64
	HandshakeUSTotal, OuterTimeout, OuterDisconnect, OuterUnverified           uint64
	InnerTimeout, InnerDisconnect, InnerRejected, TCPSampled, TCPRetransmitted uint64
}

// ShadowTLSRuntimeMetricsV2 samples all counters under the same lock.
func (h *Inbound) ShadowTLSRuntimeMetricsV2() (shadowRuntimeSnapshot, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.shadow == nil || !h.started || h.closed {
		return shadowRuntimeSnapshot{}, false
	}
	var pending uint64
	for t := range h.sessions {
		if !t.outerHandedOff.Load() {
			pending++
		}
	}
	c := h.outerStats
	q := c.quality
	return shadowRuntimeSnapshot{
		Active: uint64(len(h.sessions)), Pending: pending, Accepted: c.accepted, Completed: c.completed,
		Failed: c.failed, Canceled: c.canceled, Rejected: c.rejected,
		HandshakeUSTotal: q.handshakeUSTotal, OuterTimeout: q.outerTimeout, OuterDisconnect: q.outerDisconnect, OuterUnverified: q.outerUnverified,
		InnerTimeout: q.innerTimeout, InnerDisconnect: q.innerDisconnect, InnerRejected: q.innerRejected,
		TCPSampled: q.tcpSampled, TCPRetransmitted: q.tcpRetransmitted,
	}, true
}
