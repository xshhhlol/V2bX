package hy2

import (
	"net"
	"sync"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/core/v2/server"
	"go.uber.org/zap"
)

var _ server.TrafficLogger = (*HookServer)(nil)

type HookServer struct {
	V2bX
	Tag                   string
	logger                *zap.Logger
	traffic               map[string]*userTraffic // allocated only for active credentials
	retired               map[int]panel.UserTraffic
	ReportMinTrafficBytes int64
}

type userTraffic struct {
	uid     int
	userTag string
	counter.TrafficStorage
	mu       sync.RWMutex
	revoked  bool
	sessions map[*trafficSession]struct{}
}

// A connection keeps its original counter, not a UUID lookup that could point
// at a new owner after a panel update.
type trafficSession struct {
	*HookServer
	user       *userTraffic
	disconnect func()
}

func (s *trafficSession) LogTraffic(_ string, tx, rx uint64) bool {
	// Admission was decided for this source at authentication. Never
	// consume the legacy per-UUID rejection flag from a different peer.
	return s.user.add(tx, rx)
}

func (s *trafficSession) release() {
	s.user.mu.Lock()
	delete(s.user.sessions, s)
	if len(s.user.sessions) == 0 {
		s.user.sessions = nil
	}
	s.user.mu.Unlock()
}

// Called with the node lock held. Inactive panel users cost only a map entry.
func (h *HookServer) activeUser(uuid string) *userTraffic {
	uid := h.usersMap[uuid]
	if h.drained || uid == 0 {
		return nil
	}
	if t := h.traffic[uuid]; t != nil {
		return t
	}
	if h.traffic == nil {
		h.traffic = make(map[string]*userTraffic)
	}
	t := &userTraffic{uid: uid, userTag: format.UserTag(h.Tag, uuid)}
	h.traffic[uuid] = t
	return t
}

func (h *HookServer) AuthenticateSession(addr net.Addr, auth string, _ uint64, disconnect func()) *server.AuthenticatedSession {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	t := h.activeUser(auth)
	if t == nil {
		return nil
	}
	l, err := limiter.GetLimiter(h.Tag)
	if err != nil {
		return nil
	}
	// A credential can briefly be visible before the limiter update during
	// a panel refresh. Never bind the previous owner's rate to a new session.
	v, ok := l.UserLimitInfo.Load(t.userTag)
	if !ok || v.(*limiter.UserLimitInfo).UID != t.uid {
		return nil
	}
	if _, reject := l.CheckLimit(t.userTag, extractIPFromAddr(addr), false, true); reject {
		return nil
	}
	if current, ok := l.UserLimitInfo.Load(t.userTag); !ok || current != v {
		return nil
	}
	limit := v.(*limiter.UserLimitInfo)
	s := &trafficSession{HookServer: h, user: t, disconnect: disconnect}
	t.mu.Lock()
	if t.sessions == nil {
		t.sessions = make(map[*trafficSession]struct{})
	}
	t.sessions[s] = struct{}{}
	t.mu.Unlock()
	// Wait reads the current per-user rate atomically. A nil rate is a
	// no-op, including on live connections after a dynamic limit expires.
	return &server.AuthenticatedSession{ID: auth, TrafficLogger: s, TCPRate: limit, Release: s.release}
}

func (h *HookServer) TraceStream(server.HyStream, *server.StreamStats) {}
func (h *HookServer) UntraceStream(server.HyStream)                    {}
func (h *HookServer) LogOnlineState(string, bool)                      {}

// LogTraffic also supports direct callers without a connection-bound logger.
func (h *HookServer) LogTraffic(id string, tx, rx uint64) bool {
	h.mutex.RLock()
	t := h.traffic[id]
	h.mutex.RUnlock()
	if t == nil {
		h.mutex.Lock()
		t = h.activeUser(id)
		h.mutex.Unlock()
	}
	if t == nil {
		return false
	}
	l, err := limiter.GetLimiter(h.Tag)
	if err != nil {
		if h.logger != nil {
			h.logger.Debug("Hy2 limiter unavailable", zap.String("tag", h.Tag), zap.Error(err))
		}
		return false
	}
	// Both limiter and user records can be replaced during a live session.
	if v, ok := l.UserLimitInfo.Load(t.userTag); ok {
		rejected := &v.(*limiter.UserLimitInfo).OverLimit
		if rejected.Load() && rejected.CompareAndSwap(true, false) {
			return false
		}
	}
	return t.add(tx, rx)
}

func (t *userTraffic) add(tx, rx uint64) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.revoked {
		return false
	}
	if tx != 0 {
		t.UpCounter.Add(int64(tx))
	}
	if rx != 0 {
		t.DownCounter.Add(int64(rx))
	}
	return true
}
