//go:build xboard_snell_preview

package snell

import (
	"context"
	"errors"
	"maps"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	snellproto "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv5"
	"github.com/sagernet/sing-snell/snellv6"
	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const TypeSnell = "snell"

var (
	_ adapter.TCPInjectableInbound = (*Inbound)(nil)
	_ adapter.UpdatableInbound[option.SnellUser] = (*Inbound)(nil)
	_ snellproto.Handler = (*protocolHandler)(nil)
	errRevoked = errors.New("snell: authorization revoked")
)

type credential struct {
	name string
	key  string
}

type managedService interface {
	snellproto.Service
	UpdateUsers([]credential, [][]byte) error
}

type Inbound struct {
	inbound.Adapter
	router adapter.ConnectionRouterEx
	listener *listener.Listener
	service managedService
	shadow *shadowTransport
	outerStats shadowTLSCounters // protected by mu; lifetime of this listener

	// Serializes lifecycle changes, admission and publication of the
	// current authorization table. The patched library reads an atomic
	// immutable snapshot and retains its replay cache across updates.
	mu sync.Mutex
	users map[string]string
	sessions map[*transport]struct{}
	pending int
	closed bool
	started bool
}

type sessionKey struct{}

type transport struct {
	net.Conn
	owner *Inbound
	cancel context.CancelFunc
	callback N.CloseHandlerFunc
	admittedAt time.Time
	done atomic.Bool
	outerHandedOff atomic.Bool
	// Protected by owner.mu.
	identity credential
	revoked bool
	pending bool
}

// finish closes the physical transport (not just a logical reuse stream).
// The original callback is invoked at most once and never under owner.mu.
func (t *transport) finish(err error) {
	if !t.done.CompareAndSwap(false, true) {
		return
	}
	t.cancel()
	var retransmitted,sampled bool
	if t.owner.shadow!=nil{retransmitted,sampled=sampleTCPRetransmissions(t.Conn)}
	_ = t.Conn.Close()
	t.owner.mu.Lock()
	if t.owner.shadow!=nil{
		if sampled{
			incrementMetric(&t.owner.outerStats.quality.tcpSampled)
			if retransmitted{incrementMetric(&t.owner.outerStats.quality.tcpRetransmitted)}
		}
		maintenance:=t.revoked||t.owner.closed
		if !t.outerHandedOff.Load(){
			if maintenance{incrementMetric(&t.owner.outerStats.canceled)}else{t.owner.outerStats.recordOuterFailure(err)}
		}else if t.identity.name==""&&!maintenance{
			t.owner.outerStats.recordInnerFailure(err)
		}
	}
	delete(t.owner.sessions, t)
	if t.pending {
		t.pending = false
		t.owner.pending--
	}
	t.owner.mu.Unlock()
	if t.callback != nil {
		t.callback(err)
	}
}

func (t *transport) Close() error {
	t.finish(nil)
	return nil
}

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.SnellInboundOptions](registry, TypeSnell, NewInbound)
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, opts option.SnellInboundOptions) (adapter.Inbound, error) {
	if router == nil || logger == nil {
		return nil, errors.New("snell: missing router or logger")
	}
	if opts.Detour != "" {
		return nil, errors.New("snell: preview does not support inbound detour")
	}
	if err := validatePSKConfig(opts); err != nil {
		return nil, err
	}
	h := &Inbound{
		Adapter: inbound.NewAdapter(TypeSnell, tag),
		router: router,
		users: make(map[string]string), sessions: make(map[*transport]struct{}),
	}
	var err error
	switch opts.Version {
	case 4, 5:
		// The v4/v5 encrypted TCP framing is shared; this inlet has no v5 QUIC listener.
		obfs := snellproto.ObfsModeNone
		if opts.Obfs == "http" {
			obfs = snellproto.ObfsModeHTTP
		}
		h.service, err = snellv5.NewMultiService[credential](snellv5.ServiceOptions{
			MultiUserAuthentication: snellproto.MultiUserAuthenticationPSK, ObfsMode: obfs, Handler: (*protocolHandler)(h),
		})
	case 6:
		var mode snellv6.Mode
		mode, err = snellv6.ParseMode(opts.Mode)
		if err != nil { return nil, err }
		h.service, err = snellv6.NewMultiService[credential](snellv6.ServerOptions{
			MultiUserAuthentication: snellproto.MultiUserAuthenticationPSK, Mode: mode, Handler: (*protocolHandler)(h),
		})
	}
	if err != nil { return nil, err }
	if opts.ShadowTLS!=nil {
		h.shadow,err=newShadowTransport(h,logger,*opts.ShadowTLS)
		if err!=nil{return nil,err}
	}
	if err = h.UpdateUsers(opts.Users); err != nil { return nil, err }
	h.listener = listener.New(listener.Options{
		Context: ctx, Logger: logger, Network: []string{N.NetworkTCP},
		Listen: opts.ListenOptions, ConnectionHandler: h,
	})
	return h, nil
}

func (h *Inbound) Start(stage adapter.StartStage) error {
	if stage != adapter.StartStateStart { return nil }
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.started { return errors.New("snell: invalid listener state") }
	if err := h.listener.Start(); err != nil { return err }
	h.started = true
	return nil
}

func (h *Inbound) Close() error {
	h.mu.Lock()
	if h.closed { h.mu.Unlock(); return nil }
	h.closed = true
	sessions := make([]*transport, 0, len(h.sessions))
	for s := range h.sessions {
		s.revoked = true
		sessions = append(sessions, s)
	}
	started := h.started
	h.mu.Unlock()
	var err error
	if started { err = h.listener.Close() }
	for _, s := range sessions { s.finish(net.ErrClosed) }
	return err
}

// UpdateUsers validates the complete snapshot before publishing it. Empty
// updates deny all proxy requests; the listener remains open and can accept
// a future valid snapshot. Unchanged authenticated transports stay alive.
// No calls to the library's single-user constructor are permitted.
func (h *Inbound) UpdateUsers(users []option.SnellUser) error {
	snapshot, err := validatePSKUsers(users)
	if err != nil { return err }
	next := make(map[string]string, len(snapshot.users))
	ids := make([]credential, 0, len(snapshot.users))
	keys := make([][]byte, 0, len(snapshot.users))
	for _, u := range snapshot.users {
		if h.shadow!=nil && u.UserKey==h.shadow.password { return errors.New("snell: outer and inner credential overlap") }
		next[u.Name] = u.UserKey
		ids = append(ids, credential{name:u.Name, key:u.UserKey})
		keys = append(keys, []byte(u.UserKey))
	}
	h.mu.Lock()
	if h.closed { h.mu.Unlock(); return net.ErrClosed }
	// Preserve hot-key ranking for unchanged snapshots.
	if maps.Equal(h.users, next) { h.mu.Unlock(); return nil }
	if err = h.service.UpdateUsers(ids, keys); err != nil { h.mu.Unlock(); return err }
	h.users = next
	var victims []*transport
	for s := range h.sessions {
		if len(next) == 0 || (s.identity.name != "" && next[s.identity.name] != s.identity.key) {
			s.revoked = true
			victims = append(victims, s)
		}
	}
	h.mu.Unlock()
	for _, s := range victims { s.finish(errRevoked) }
	return nil
}

// CloseUserTransports disconnects a user without changing the authorization
// table. A still-authorized user may reconnect. Entitlement revocation must
// use UpdateUsers to remove the credential first.
func (h *Inbound) CloseUserTransports(name string) int {
	h.mu.Lock()
	var victims []*transport
	for s := range h.sessions {
		if name != "" && s.identity.name == name {
			s.revoked = true
			victims = append(victims, s)
		}
	}
	h.mu.Unlock()
	for _, s := range victims { s.finish(errRevoked) }
	return len(victims)
}

func (h *Inbound) NewConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	h.mu.Lock()
	if h.closed || len(h.users) == 0 || h.pending >= maxPendingHandshakes ||
		(h.shadow!=nil&&!h.shadow.allowsSource(metadata.Source.Addr)) {
		if h.shadow!=nil{incrementMetric(&h.outerStats.rejected)}
		h.mu.Unlock()
		N.CloseOnHandshakeFailure(conn, onClose, errRevoked)
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &transport{Conn: conn, owner: h, cancel: cancel, callback: onClose, admittedAt:time.Now(), pending:true}
	h.pending++
	h.sessions[s] = struct{}{}
	if h.shadow!=nil{incrementMetric(&h.outerStats.accepted)}
	h.mu.Unlock()
	// Bound unauthenticated handshakes (also covers the first UDP packet).
	if err := conn.SetReadDeadline(time.Now().Add(15*time.Second)); err != nil {
		s.finish(err)
		return
	}
	ctx = context.WithValue(adapter.WithContext(ctx, &metadata), sessionKey{}, s)
	if h.shadow!=nil {
		h.shadow.accept(ctx,s,metadata)
		return
	}
	err := h.service.NewConnection(ctx, s, metadata.Source, s.finish)
	if err != nil { s.finish(err) }
	// On success the protocol handler/transport owns closure. UDP may
	// return here before its asynchronously routed packet connection closes.
}

func (h *Inbound) authorize(ctx context.Context) (*transport, string, bool) {
	s, ok := ctx.Value(sessionKey{}).(*transport)
	id, authed := auth.UserFromContext[credential](ctx)
	if !ok || s == nil || s.owner != h || !authed || id.name == "" || id.key == "" {
		return s, "", false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || s.revoked || s.done.Load() || h.users[id.name] != id.key {
		return s, "", false
	}
	if s.identity.name == "" {
		if err := s.Conn.SetReadDeadline(time.Time{}); err != nil { return s, "", false }
		s.identity = id
		if s.pending { s.pending = false; h.pending-- }
	} else if s.identity != id {
		// One physical transport must never change accounting identity.
		return s, "", false
	}
	return s, id.name, true
}

type protocolHandler Inbound

func (p *protocolHandler) metadata(ctx context.Context, source, destination M.Socksaddr) (adapter.InboundContext, *transport, bool) {
	h := (*Inbound)(p)
	s, name, ok := h.authorize(ctx)
	if !ok { return adapter.InboundContext{}, s, false }
	_, meta := adapter.ExtendContext(ctx)
	meta.Inbound, meta.InboundType = h.Tag(), h.Type()
	meta.Source, meta.Destination = source, destination
	meta.User = name
	return *meta, s, true
}

func (p *protocolHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	meta, s, ok := p.metadata(ctx, source, destination)
	if !ok {
		if s != nil { s.finish(errRevoked) }
		N.CloseOnHandshakeFailure(conn, onClose, errRevoked)
		return
	}
	meta.Network = N.NetworkTCP
	(*Inbound)(p).router.RouteConnectionEx(ctx, conn, meta, onClose)
}

func (p *protocolHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if (*Inbound)(p).shadow!=nil {
		if s,ok:=ctx.Value(sessionKey{}).(*transport);ok&&s!=nil{s.finish(errRevoked)}
		N.CloseOnHandshakeFailure(conn,onClose,errRevoked)
		return
	}
	meta, s, ok := p.metadata(ctx, source, destination)
	if !ok {
		if s != nil { s.finish(errRevoked) }
		N.CloseOnHandshakeFailure(conn, onClose, errRevoked)
		return
	}
	meta.Network = N.NetworkUDP
	meta.UDPDisableDomainUnmapping = true
	(*Inbound)(p).router.RoutePacketConnectionEx(ctx, conn, meta, onClose)
}
