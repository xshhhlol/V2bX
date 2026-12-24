package hy2

import (
	"fmt"
	"net"
	"sync"

	"github.com/InazumaV/V2bX/api/panel"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/apernet/hysteria/core/v2/server"
)

var _ server.Authenticator = &V2bX{}
var _ server.SessionAuthenticator = &HookServer{}

// Each independent Hy2 node owns its own credential table. The same UUID may
// belong to different panel users under different tags.
type V2bX struct {
	mutex    sync.RWMutex
	usersMap map[string]int
	drained  bool
}

func (v *V2bX) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	v.mutex.RLock()
	defer v.mutex.RUnlock()
	if !v.drained && v.usersMap[auth] != 0 {
		return true, auth
	}
	return false, ""
}

func (h *Hysteria2) trafficHook(tag string) *HookServer {
	h.nodesMu.RLock()
	defer h.nodesMu.RUnlock()
	hook, _ := h.Hy2nodes[tag].TrafficLogger.(*HookServer)
	return hook
}

func (h *Hysteria2) AddUsers(p *vCore.AddUsersParams) (int, error) {
	if err := h.ApplyUsers(p, nil); err != nil {
		return 0, err
	}
	return len(p.Users), nil
}

func (h *Hysteria2) DelUsers(users []panel.UserInfo, tag string, info *panel.NodeInfo) error {
	return h.ApplyUsers(&vCore.AddUsersParams{Tag: tag, NodeInfo: info}, users)
}

// ApplyUsers publishes one node's credential delta under a single lock. A
// repeated (UUID, UID) pair preserves live connections and unreported bytes.
func (h *Hysteria2) ApplyUsers(p *vCore.AddUsersParams, deleted []panel.UserInfo) error {
	hook := h.trafficHook(p.Tag)
	if hook == nil {
		return fmt.Errorf("hy2 node %q not found", p.Tag)
	}
	var replacements map[string]int
	if len(deleted) > 0 && len(p.Users) > 0 {
		replacements = make(map[string]int, len(p.Users))
		for _, u := range p.Users {
			replacements[u.Uuid] = u.Id
		}
	}
	hook.mutex.Lock()
	if hook.drained {
		hook.mutex.Unlock()
		return fmt.Errorf("hy2 node %q is closing", p.Tag)
	}
	if hook.usersMap == nil {
		hook.usersMap = make(map[string]int, len(p.Users))
	}
	var disconnect []func()
	for _, u := range deleted {
		uid := hook.usersMap[u.Uuid]
		// A delayed removal must never evict a new owner of the same UUID.
		if uid == 0 || (u.Id != 0 && uid != u.Id) || replacements[u.Uuid] == uid {
			continue
		}
		hook.retire(u.Uuid, &disconnect)
		delete(hook.usersMap, u.Uuid)
	}
	for _, u := range p.Users {
		if previous := hook.usersMap[u.Uuid]; previous != 0 && previous != u.Id {
			hook.retire(u.Uuid, &disconnect)
		}
		hook.usersMap[u.Uuid] = u.Id
	}
	hook.mutex.Unlock()
	// Closing QUIC can run callbacks. Never hold the users lock while doing so.
	for _, closeSession := range disconnect {
		closeSession()
	}
	return nil
}

// retire runs with the node lock held. First exclude and finish any concurrent
// packet accounting, then preserve its original UID even if the UUID is reused.
func (h *HookServer) retire(uuid string, disconnect *[]func()) {
	t := h.traffic[uuid]
	if t == nil {
		return
	}
	delete(h.traffic, uuid)
	t.mu.Lock()
	t.revoked = true
	for s := range t.sessions {
		if s.disconnect != nil {
			*disconnect = append(*disconnect, s.disconnect)
		}
	}
	t.sessions = nil
	up, down, ok := t.TakeAbove(0, true)
	t.mu.Unlock()
	if ok {
		if h.retired == nil {
			h.retired = make(map[int]panel.UserTraffic)
		}
		addTraffic(h.retired, t.uid, up, down)
	}
}

func addTraffic(totals map[int]panel.UserTraffic, uid int, up, down int64) {
	item := totals[uid]
	item.UID = uid
	item.Upload += up
	item.Download += down
	totals[uid] = item
}

func (h *Hysteria2) GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error) {
	hook := h.trafficHook(tag)
	if hook == nil {
		return nil, nil
	}
	hook.mutex.Lock()
	defer hook.mutex.Unlock()
	return hook.collect(reset), nil
}

// collect includes retired counters regardless of threshold. Merge by UID
// because the panel accepts one entry per user, including across UUID rotation.
func (h *HookServer) collect(reset bool) []panel.UserTraffic {
	totals := make(map[int]panel.UserTraffic, len(h.retired))
	for uid, item := range h.retired {
		totals[uid] = item
	}
	if reset {
		h.retired = nil
	}
	for _, t := range h.traffic {
		threshold := h.ReportMinTrafficBytes
		if _, retired := totals[t.uid]; retired {
			threshold = 0
		}
		if up, down, ok := t.TakeAbove(threshold, reset); ok {
			addTraffic(totals, t.uid, up, down)
		}
	}
	result := make([]panel.UserTraffic, 0, len(totals))
	for _, item := range totals {
		result = append(result, item)
	}
	return result
}

// DrainUserTraffic is terminal. Stop authentication and accounting before the
// last report so no bytes can arrive between draining this tag and DelNode.
func (h *Hysteria2) DrainUserTraffic(tag string) []panel.UserTraffic {
	hook := h.trafficHook(tag)
	if hook == nil {
		return nil
	}
	return hook.drain()
}

func (h *HookServer) drain() []panel.UserTraffic {
	var disconnect []func()
	h.mutex.Lock()
	h.drained = true
	h.usersMap = nil
	for uuid := range h.traffic {
		h.retire(uuid, &disconnect)
	}
	result := h.collect(true)
	h.mutex.Unlock()
	for _, closeSession := range disconnect {
		closeSession()
	}
	return result
}
