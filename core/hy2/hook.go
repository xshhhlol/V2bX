package hy2

import (
	"sync"

	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/core/v2/server"
	"go.uber.org/zap"
)

var _ server.TrafficLogger = (*HookServer)(nil)

type HookServer struct {
	Tag                   string
	logger                *zap.Logger
	traffic               sync.Map // UUID -> *userTraffic for this node
	ReportMinTrafficBytes int64
}

type userTraffic struct {
	userTag string
	counter.TrafficStorage
}

func (h *HookServer) TraceStream(stream server.HyStream, stats *server.StreamStats) {
}

func (h *HookServer) UntraceStream(stream server.HyStream) {
}

func (h *HookServer) LogTraffic(id string, tx, rx uint64) bool {
	l, err := limiter.GetLimiter(h.Tag)
	if err != nil {
		h.logger.Error("Get limiter error", zap.String("tag", h.Tag), zap.Error(err))
		return false
	}

	// Cache only the immutable lookup key. Both the limiter and its user
	// records can be replaced during a live session.
	cached, found := h.traffic.Load(id)
	var traffic *userTraffic
	if found {
		traffic = cached.(*userTraffic)
	} else {
		traffic = &userTraffic{userTag: format.UserTag(h.Tag, id)}
	}
	if v, ok := l.UserLimitInfo.Load(traffic.userTag); ok {
		rejected := &v.(*limiter.UserLimitInfo).OverLimit
		if rejected.Load() && rejected.CompareAndSwap(true, false) {
			return false
		}
	}

	if !found {
		actual, _ := h.traffic.LoadOrStore(id, traffic)
		traffic = actual.(*userTraffic)
	}
	// Hy2 calls this for every TCP copy and UDP packet, usually in one direction.
	if tx != 0 {
		traffic.UpCounter.Add(int64(tx))
	}
	if rx != 0 {
		traffic.DownCounter.Add(int64(rx))
	}
	return true
}

func (s *HookServer) LogOnlineState(id string, online bool) {
}
