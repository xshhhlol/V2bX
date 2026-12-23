package limiter

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/conf"
	"github.com/juju/ratelimit"
)

var limitLock sync.RWMutex
var limiter map[string]*Limiter

func Init() {
	limitLock.Lock()
	defer limitLock.Unlock()
	limiter = map[string]*Limiter{}
}

type Limiter struct {
	visits        atomic.Pointer[VisitMonitor]
	rules         atomic.Pointer[auditRules]
	SpeedLimit    int
	UserOnlineIP  *sync.Map      // Key: TagUUID, value: {Key: Ip, value: Uid}
	OldUserOnline *sync.Map      // Key: Ip, value: Uid
	UUIDtoUID     map[string]int // Key: UUID, value: Uid
	UserLimitInfo *sync.Map      // Key: TagUUID value: UserLimitInfo
	SpeedLimiter  *sync.Map      // key: TagUUID, value: *ratelimit.Bucket
	// CheckLimit takes a read lock. User updates and the online report
	// rotate the maps under a write lock, without dropping a concurrent check.
	stateMu   sync.RWMutex
	AliveList map[int]int // Key: Uid, value: alive_ip
}

type UserLimitInfo struct {
	UID               int
	SpeedLimit        int
	DeviceLimit       int
	DynamicSpeedLimit int
	ExpireTime        int64
	OverLimit         atomic.Bool
	// Serializes bucket creation, IP admission and dynamic limits for this user.
	mu sync.Mutex
}

func AddLimiter(tag string, l *conf.LimitConfig, users []panel.UserInfo, aliveList map[int]int) *Limiter {
	info := &Limiter{
		SpeedLimit:    l.SpeedLimit,
		UserOnlineIP:  new(sync.Map),
		UserLimitInfo: new(sync.Map),
		SpeedLimiter:  new(sync.Map),
		AliveList:     aliveList,
		OldUserOnline: new(sync.Map),
		UUIDtoUID:     make(map[string]int, len(users)),
	}
	info.addUsers(tag, users)
	limitLock.Lock()
	limiter[tag] = info
	limitLock.Unlock()
	return info
}

func GetLimiter(tag string) (info *Limiter, err error) {
	limitLock.RLock()
	info, ok := limiter[tag]
	limitLock.RUnlock()
	if !ok {
		return nil, errors.New("not found")
	}
	return info, nil
}

func DeleteLimiter(tag string) {
	limitLock.Lock()
	delete(limiter, tag)
	limitLock.Unlock()
}

func (l *Limiter) addUsers(tag string, users []panel.UserInfo) {
	for i := range users {
		u := &users[i]
		l.UUIDtoUID[u.Uuid] = u.Id
		l.UserLimitInfo.Store(format.UserTag(tag, u.Uuid), &UserLimitInfo{
			UID: u.Id, SpeedLimit: u.SpeedLimit, DeviceLimit: u.DeviceLimit,
		})
	}
}

func (l *Limiter) UpdateUser(tag string, added []panel.UserInfo, deleted []panel.UserInfo) {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	for i := range deleted {
		key := format.UserTag(tag, deleted[i].Uuid)
		l.UserLimitInfo.Delete(key)
		l.UserOnlineIP.Delete(key)
		l.SpeedLimiter.Delete(key)
		delete(l.UUIDtoUID, deleted[i].Uuid)
		delete(l.AliveList, deleted[i].Id)
	}
	l.addUsers(tag, added)
}

func (l *Limiter) UpdateDynamicSpeedLimit(tag, uuid string, limit int, expire time.Time) error {
	key := format.UserTag(tag, uuid)
	l.stateMu.RLock()
	defer l.stateMu.RUnlock()
	v, ok := l.UserLimitInfo.Load(key)
	if !ok {
		return errors.New("not found")
	}
	u := v.(*UserLimitInfo)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.DynamicSpeedLimit = limit
	u.ExpireTime = expire.Unix()
	return nil
}

func (l *Limiter) CheckLimit(taguuid string, ip string, isTcp bool, noSSUDP bool) (*ratelimit.Bucket, bool) {
	l.stateMu.RLock()
	defer l.stateMu.RUnlock()
	v, ok := l.UserLimitInfo.Load(taguuid)
	if !ok {
		return nil, true
	}
	u := v.(*UserLimitInfo)
	u.mu.Lock()
	defer u.mu.Unlock()

	userLimit := determineSpeedLimit(u.SpeedLimit, u.DynamicSpeedLimit)
	if u.ExpireTime != 0 && u.ExpireTime < time.Now().Unix() {
		userLimit = u.SpeedLimit
		if u.SpeedLimit != 0 {
			u.DynamicSpeedLimit = 0
			u.ExpireTime = 0
		} else {
			l.UserLimitInfo.CompareAndDelete(taguuid, u)
		}
	}
	if noSSUDP && !l.recordIP(taguuid, strings.TrimPrefix(ip, "::ffff:"), u) {
		return nil, true
	}

	limit := int64(determineSpeedLimit(l.SpeedLimit, userLimit)) * 1000000 / 8
	if limit <= 0 {
		return nil, false
	}
	// The bucket's capacity is exactly the configured bytes per second.
	// Do not refill it on reconnect, or reuse it after a rate change.
	if v, ok := l.SpeedLimiter.Load(taguuid); ok {
		bucket := v.(*ratelimit.Bucket)
		if bucket.Capacity() == limit {
			return bucket, false
		}
	}
	bucket := ratelimit.NewBucketWithQuantum(time.Second, limit, limit)
	l.SpeedLimiter.Store(taguuid, bucket)
	return bucket, false
}

// recordIP runs with stateMu held for reading and the user's mutex held.
// Check device eligibility before publishing an IP to other checks.
func (l *Limiter) recordIP(taguuid, ip string, u *UserLimitInfo) bool {
	var ips *sync.Map
	if v, ok := l.UserOnlineIP.Load(taguuid); ok {
		ips = v.(*sync.Map)
		if _, ok := ips.Load(ip); ok {
			return true
		}
	}
	if previous, ok := l.OldUserOnline.Load(ip); ok {
		if previous.(int) == u.UID {
			l.OldUserOnline.Delete(ip)
		}
	} else if u.DeviceLimit > 0 && u.DeviceLimit <= l.AliveList[u.UID] {
		return false
	}
	if ips == nil {
		ips = new(sync.Map)
		l.UserOnlineIP.Store(taguuid, ips)
	}
	ips.Store(ip, u.UID)
	return true
}

func (l *Limiter) GetOnlineDevice() (*[]panel.OnlineUser, error) {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	var onlineUser []panel.OnlineUser
	l.OldUserOnline.Clear()
	l.UserOnlineIP.Range(func(_, value any) bool {
		ipMap := value.(*sync.Map)
		ipMap.Range(func(key, value interface{}) bool {
			uid := value.(int)
			ip := key.(string)
			l.OldUserOnline.Store(ip, uid)
			onlineUser = append(onlineUser, panel.OnlineUser{UID: uid, IP: ip})
			return true
		})
		return true
	})
	l.UserOnlineIP.Clear()
	return &onlineUser, nil
}

type UserIpList struct {
	Uid    int      `json:"Uid"`
	IpList []string `json:"Ips"`
}

func (l *Limiter) SetAlive(list map[int]int) {
	l.stateMu.Lock()
	l.AliveList = list
	l.stateMu.Unlock()
}
