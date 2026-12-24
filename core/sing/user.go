package sing

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/core"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/hysteria"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tuic"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
)

func (b *Sing) AddUsers(p *core.AddUsersParams) (added int, err error) {
	in, found := b.box.Inbound().Get(p.Tag)
	if !found {
		return 0, errors.New("the inbound not found")
	}
	b.users.mapLock.Lock()
	defer b.users.mapLock.Unlock()
	switch p.NodeInfo.Type {
	case "vless":
		us := make([]option.VLESSUser, len(p.Users))
		for i := range p.Users {
			us[i] = option.VLESSUser{
				Name: p.Users[i].Uuid,
				Flow: p.VAllss.Flow,
				UUID: p.Users[i].Uuid,
			}
		}
		err = in.(*vless.Inbound).AddUsers(us)
	case "vmess":
		us := make([]option.VMessUser, len(p.Users))
		for i := range p.Users {
			us[i] = option.VMessUser{
				Name: p.Users[i].Uuid,
				UUID: p.Users[i].Uuid,
			}
		}
		err = in.(*vmess.Inbound).AddUsers(us)
	case "shadowsocks":
		us := make([]option.ShadowsocksUser, len(p.Users))
		for i := range p.Users {
			password, passwordErr := shadowsocksUserPassword(p.Users[i].Uuid, p.Shadowsocks.Cipher)
			if passwordErr != nil {
				return 0, passwordErr
			}
			us[i] = option.ShadowsocksUser{
				Name:     p.Users[i].Uuid,
				Password: password,
			}
		}
		err = in.(*shadowsocks.MultiInbound).AddUsers(us)
	case "trojan":
		us := make([]option.TrojanUser, len(p.Users))
		for i := range p.Users {
			us[i] = option.TrojanUser{
				Name:     p.Users[i].Uuid,
				Password: p.Users[i].Uuid,
			}
		}
		err = in.(*trojan.Inbound).AddUsers(us)
	case "tuic":
		us := make([]option.TUICUser, len(p.Users))
		id := make([]int, len(p.Users))
		for i := range p.Users {
			us[i] = option.TUICUser{
				Name:     p.Users[i].Uuid,
				UUID:     p.Users[i].Uuid,
				Password: p.Users[i].Uuid,
			}
			id[i] = p.Users[i].Id
		}
		err = in.(*tuic.Inbound).AddUsers(us, id)
	case "hysteria":
		us := make([]option.HysteriaUser, len(p.Users))
		for i := range p.Users {
			us[i] = option.HysteriaUser{
				Name:       p.Users[i].Uuid,
				AuthString: p.Users[i].Uuid,
			}
		}
		err = in.(*hysteria.Inbound).AddUsers(us)
	case "hysteria2":
		us := make([]option.Hysteria2User, len(p.Users))
		id := make([]int, len(p.Users))
		for i := range p.Users {
			us[i] = option.Hysteria2User{
				Name:     p.Users[i].Uuid,
				Password: p.Users[i].Uuid,
			}
			id[i] = p.Users[i].Id
		}
		err = in.(*hysteria2.Inbound).AddUsers(us, id)
	case "anytls":
		us := make([]option.AnyTLSUser, len(p.Users))
		for i := range p.Users {
			us[i] = option.AnyTLSUser{
				Name:     p.Users[i].Uuid,
				Password: p.Users[i].Uuid,
			}
		}
		err = in.(*anytls.Inbound).AddUsers(us)
	}
	if err != nil {
		return 0, err
	}
	b.indexUsers(p)
	return len(p.Users), err
}

// Preserve the panel's existing subscription convention. Changing this to
// random PSKs requires a coordinated panel/client migration.
func shadowsocksUserPassword(value, method string) (string, error) {
	length := 0
	switch method {
	case "2022-blake3-aes-128-gcm":
		length = 16
	case "2022-blake3-aes-256-gcm":
		length = 32
	}
	if length == 0 {
		return value, nil
	}
	if len(value) < length {
		return "", fmt.Errorf("SS2022 user credential must contain at least %d bytes for %s", length, method)
	}
	return base64.StdEncoding.EncodeToString([]byte(value[:length])), nil
}

func (b *Sing) GetUserTraffic(tag, uuid string, reset bool) (up int64, down int64) {
	if v, ok := b.hookServer.counter.Load(tag); ok {
		c := v.(*counter.TrafficCounter)
		if stored, ok := c.Counters.Load(uuid); ok {
			up, down, _ = stored.(*counter.TrafficStorage).TakeAbove(0, reset)
			return
		}
	}
	return 0, 0
}

func (b *Sing) indexUsers(p *core.AddUsersParams) {
	users := b.users.uidMap[p.Tag]
	if users == nil && len(p.Users) > 0 {
		users = make(map[string]int, len(p.Users))
		b.users.uidMap[p.Tag] = users
	}
	for _, u := range p.Users {
		users[u.Uuid] = u.Id
	}
}

// Save counters under the original UID, even if the panel immediately reuses
// the UUID. A deleted account cannot reach the normal threshold later.
func (b *Sing) retireUsers(tag string, deleted []panel.UserInfo) {
	v, _ := b.hookServer.counter.Load(tag)
	tc, _ := v.(*counter.TrafficCounter)
	users := b.users.uidMap[tag]
	for _, u := range deleted {
		uid := users[u.Uuid]
		delete(users, u.Uuid)
		if tc == nil {
			continue
		}
		value, ok := tc.Counters.LoadAndDelete(u.Uuid)
		if !ok || uid == 0 {
			continue
		}
		up, down, ok := value.(*counter.TrafficStorage).TakeAbove(0, true)
		if !ok {
			continue
		}
		batch := b.users.retired[tag]
		if batch == nil {
			batch = make(map[int][2]int64)
			b.users.retired[tag] = batch
		}
		n := batch[uid]
		batch[uid] = [2]int64{n[0] + up, n[1] + down}
	}
}

func (b *Sing) GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error) {
	return b.collectTraffic(tag, reset, false), nil
}

func (b *Sing) DrainUserTraffic(tag string) []panel.UserTraffic {
	// Retire authenticated sessions first. They may still have active streams
	// when the node is removed, even if no account list update was received.
	if b.box != nil {
		if in, ok := b.box.Inbound().Get(tag); ok {
			switch handler := in.(type) {
			case *anytls.Inbound, *tuic.Inbound:
				b.users.mapLock.RLock()
				names := make([]string, 0, len(b.users.uidMap[tag]))
				for name := range b.users.uidMap[tag] {
					names = append(names, name)
				}
				b.users.mapLock.RUnlock()
				_ = handler.(UserDeleter).DelUsers(names)
			}
		}
	}
	return b.collectTraffic(tag, true, true)
}

func (b *Sing) collectTraffic(tag string, reset, drain bool) []panel.UserTraffic {
	b.users.mapLock.Lock()
	defer b.users.mapLock.Unlock()
	users := b.users.uidMap[tag]
	retired := b.users.retired[tag]
	var result []panel.UserTraffic
	for id, n := range retired {
		result = append(result, panel.UserTraffic{UID: id, Upload: n[0], Download: n[1]})
	}
	if reset {
		delete(b.users.retired, tag)
	}
	if v, ok := b.hookServer.counter.Load(tag); ok {
		minimum := b.nodeReportMinTrafficBytes[tag]
		if drain {
			minimum = 0
		}
		v.(*counter.TrafficCounter).Counters.Range(func(key, value any) bool {
			uid := users[key.(string)]
			if uid == 0 {
				return true
			}
			up, down, report := value.(*counter.TrafficStorage).TakeAbove(minimum, reset)
			if report {
				result = append(result, panel.UserTraffic{UID: uid, Upload: up, Download: down})
			}
			return true
		})
	}
	return result
}

type anyTLSBatch interface {
	ApplyUsers([]string, []option.AnyTLSUser) error
}
type tuicBatch interface {
	ApplyUsers([]string, []option.TUICUser, []int) error
}

func (b *Sing) ApplyUsers(p *core.AddUsersParams, deleted []panel.UserInfo) error {
	if len(deleted) == 0 || len(p.Users) == 0 || (p.Type != "anytls" && p.Type != "tuic") {
		return core.ApplyUsersSequentially(b, p, deleted)
	}
	in, ok := b.box.Inbound().Get(p.Tag)
	if !ok {
		return errors.New("inbound not found")
	}
	// Older published sing-box_mod builds only provide AddUsers/DelUsers.
	a, aok := in.(anyTLSBatch)
	t, tok := in.(tuicBatch)
	if !aok && !tok {
		return core.ApplyUsersSequentially(b, p, deleted)
	}
	names := make([]string, len(deleted))
	for i, u := range deleted {
		names[i] = u.Uuid
	}
	b.users.mapLock.Lock()
	defer b.users.mapLock.Unlock()
	if aok {
		users := make([]option.AnyTLSUser, len(p.Users))
		for i, u := range p.Users {
			users[i] = option.AnyTLSUser{Name: u.Uuid, Password: u.Uuid}
		}
		if err := a.ApplyUsers(names, users); err != nil {
			return err
		}
	} else {
		users := make([]option.TUICUser, len(p.Users))
		ids := make([]int, len(users))
		for i, u := range p.Users {
			users[i] = option.TUICUser{Name: u.Uuid, UUID: u.Uuid, Password: u.Uuid}
			ids[i] = u.Id
		}
		if err := t.ApplyUsers(names, users, ids); err != nil {
			return err
		}
	}
	b.retireUsers(p.Tag, deleted)
	b.indexUsers(p)
	return nil
}

type UserDeleter interface {
	DelUsers(uuid []string) error
}

func (b *Sing) DelUsers(users []panel.UserInfo, tag string, info *panel.NodeInfo) error {
	var del UserDeleter
	if i, found := b.box.Inbound().Get(tag); found {
		switch info.Type {
		case "vmess":
			del = i.(*vmess.Inbound)
		case "vless":
			del = i.(*vless.Inbound)
		case "shadowsocks":
			del = i.(*shadowsocks.MultiInbound)
		case "trojan":
			del = i.(*trojan.Inbound)
		case "tuic":
			del = i.(*tuic.Inbound)
		case "hysteria":
			del = i.(*hysteria.Inbound)
		case "hysteria2":
			del = i.(*hysteria2.Inbound)
		case "anytls":
			del = i.(*anytls.Inbound)
		}
	} else {
		return errors.New("the inbound not found")
	}
	uuids := make([]string, len(users))
	b.users.mapLock.Lock()
	defer b.users.mapLock.Unlock()
	for i := range users {
		uuids[i] = users[i].Uuid
	}
	if err := del.DelUsers(uuids); err != nil {
		return err
	}
	b.retireUsers(tag, users)
	return nil
}
