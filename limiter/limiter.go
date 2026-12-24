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
	UserOnlineIP  *sync.Map      // Key: TagUUID, value: {Key: (UID, IP)}
	OldUserOnline *sync.Map      // Key: (UID, IP)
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
	mu   sync.Mutex
	live atomic.Pointer[liveRate]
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
		// The next panel snapshot owns the global online counts. Do not
		// erase them when this UID merely rotates its local credential.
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
	l.refreshRate(key, u)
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

	if noSSUDP && !l.recordIP(taguuid, strings.TrimPrefix(ip, "::ffff:"), u) {
		return nil, true
	}
	return l.refreshRate(taguuid, u), false
}

// Reuse the same limit object for all live streams of this credential.
// A dynamic limit expires even when no new stream is opened.
type liveRate struct {
	current, base *ratelimit.Bucket
	expires       int64
}

func (u *UserLimitInfo) Wait(n int64) {
	rate := u.live.Load()
	if rate == nil {
		return
	}
	bucket := rate.current
	if rate.expires != 0 && time.Now().Unix() >= rate.expires {
		bucket = rate.base
	}
	if bucket != nil {
		bucket.Wait(n)
	}
}

func (l *Limiter) refreshRate(taguuid string, u *UserLimitInfo) *ratelimit.Bucket {
	previous := u.live.Load()
	if u.ExpireTime != 0 && time.Now().Unix() >= u.ExpireTime {
		u.DynamicSpeedLimit, u.ExpireTime = 0, 0
	}
	base := int64(determineSpeedLimit(l.SpeedLimit, u.SpeedLimit)) * 125000
	speed := int64(determineSpeedLimit(l.SpeedLimit, determineSpeedLimit(u.SpeedLimit, u.DynamicSpeedLimit))) * 125000
	if speed <= 0 {
		if previous != nil {
			u.live.Store(nil)
			l.SpeedLimiter.Delete(taguuid)
		}
		return nil
	}
	if previous != nil && previous.current.Capacity() == speed && previous.expires == u.ExpireTime &&
		((previous.base == nil && base == 0) || (previous.base != nil && previous.base.Capacity() == base)) {
		return previous.current
	}
	bucket := func(n int64) *ratelimit.Bucket {
		if n <= 0 {
			return nil
		}
		if previous != nil {
			if previous.current.Capacity() == n {
				return previous.current
			}
			if previous.base != nil && previous.base.Capacity() == n {
				return previous.base
			}
		}
		return ratelimit.NewBucketWithQuantum(time.Second, n, n)
	}
	current := bucket(speed)
	normal := current
	if base != speed {
		normal = bucket(base)
	}
	u.live.Store(&liveRate{current: current, base: normal, expires: u.ExpireTime})
	l.SpeedLimiter.Store(taguuid, current)
	return current
}

// Quota changes leave the authentication table and IP history intact.
func (l *Limiter) UpdateLimits(tag string, changed []panel.UserInfo) {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	for _, change := range changed {
		key := format.UserTag(tag, change.Uuid)
		if v, ok := l.UserLimitInfo.Load(key); ok {
			u := v.(*UserLimitInfo)
			u.DeviceLimit = change.DeviceLimit
			if u.SpeedLimit != change.SpeedLimit {
				u.SpeedLimit = change.SpeedLimit
				l.refreshRate(key, u)
			}
		}
	}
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
	key := panel.OnlineUser{UID: u.UID, IP: ip}
	if _, previous := l.OldUserOnline.LoadAndDelete(key); !previous && u.DeviceLimit > 0 && u.DeviceLimit <= l.AliveList[u.UID] {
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
			l.OldUserOnline.Store(panel.OnlineUser{UID: uid, IP: ip}, struct{}{})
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
