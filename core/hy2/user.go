package hy2

import (
	"net"
	"sync"

	"github.com/InazumaV/V2bX/api/panel"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/apernet/hysteria/core/v2/server"
)

var _ server.Authenticator = &V2bX{}

type V2bX struct {
	usersMap map[string]int
	mutex    sync.RWMutex
}

func (v *V2bX) Authenticate(addr net.Addr, auth string, tx uint64) (ok bool, id string) {
	v.mutex.RLock()
	defer v.mutex.RUnlock()
	if _, exists := v.usersMap[auth]; exists {
		return true, auth
	}
	return false, ""
}

func (h *Hysteria2) AddUsers(p *vCore.AddUsersParams) (added int, err error) {
	h.Auth.mutex.Lock()
	defer h.Auth.mutex.Unlock()
	if h.Auth.usersMap == nil {
		h.Auth.usersMap = make(map[string]int, len(p.Users))
	}
	for _, u := range p.Users {
		h.Auth.usersMap[u.Uuid] = u.Id
	}
	return len(p.Users), nil
}

func (h *Hysteria2) trafficHook(tag string) *HookServer {
	h.nodesMu.RLock()
	defer h.nodesMu.RUnlock()
	hook, _ := h.Hy2nodes[tag].TrafficLogger.(*HookServer)
	return hook
}

func (h *Hysteria2) DelUsers(users []panel.UserInfo, tag string, _ *panel.NodeInfo) error {
	hook := h.trafficHook(tag)
	h.Auth.mutex.Lock()
	defer h.Auth.mutex.Unlock()
	for _, u := range users {
		delete(h.Auth.usersMap, u.Uuid)
		if hook != nil {
			hook.traffic.Delete(u.Uuid)
		}
	}
	return nil
}

func (h *Hysteria2) GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error) {
	hook := h.trafficHook(tag)
	if hook == nil {
		return nil, nil
	}
	var result []panel.UserTraffic
	h.Auth.mutex.RLock()
	defer h.Auth.mutex.RUnlock()
	hook.traffic.Range(func(key, value any) bool {
		id := key.(string)
		traffic := value.(*userTraffic)
		up, down, ok := traffic.TakeAbove(hook.ReportMinTrafficBytes, reset)
		if !ok {
			return true
		}
		uid := h.Auth.usersMap[id]
		if uid == 0 {
			hook.traffic.Delete(id)
			return true
		}
		result = append(result, panel.UserTraffic{UID: uid, Upload: up, Download: down})
		return true
	})
	return result, nil
}
