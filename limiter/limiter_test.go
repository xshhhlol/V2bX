package limiter

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/conf"
	"github.com/juju/ratelimit"
)

func TestDeviceLimitAcrossReports(t *testing.T) {
	Init()
	user := panel.UserInfo{Id: 5, Uuid: "test", DeviceLimit: 1}
	l := AddLimiter(t.Name(), &conf.LimitConfig{}, []panel.UserInfo{user}, nil)
	key := format.UserTag(t.Name(), user.Uuid)
	const ip = "192.0.2.5"
	check := func(address string, track, blocked bool) {
		t.Helper()
		if bucket, reject := l.CheckLimit(key, address, track, track); reject != blocked || bucket != nil {
			t.Fatalf("%s track=%v: reject=%v bucket=%v", address, track, reject, bucket)
		}
	}
	report := func(want ...panel.OnlineUser) {
		t.Helper()
		got, err := l.GetOnlineDevice()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(*got, want) {
			t.Fatalf("got %v, want %v", *got, want)
		}
	}
	if _, reject := l.CheckLimit("unknown", ip, true, true); !reject {
		t.Fatal("unknown user accepted")
	}
	check("::ffff:"+ip, true, false)
	check(ip, true, false)
	report(panel.OnlineUser{UID: 5, IP: ip})
	l.SetAlive(map[int]int{5: 1})
	check("192.0.2.6", true, true)
	check("192.0.2.6", false, false)
	check(ip, true, false)
	check("192.0.2.6", true, true)
	report(panel.OnlineUser{UID: 5, IP: ip})
	report()
	check(ip, true, true)
	report()
}

func TestSharedBucketAndRefresh(t *testing.T) {
	Init()
	user := panel.UserInfo{Id: 1, Uuid: "active", SpeedLimit: 120}
	users := []panel.UserInfo{user}
	l := AddLimiter(t.Name(), &conf.LimitConfig{SpeedLimit: 90}, users, nil)
	key := format.UserTag(t.Name(), user.Uuid)
	const ip = "192.0.2.1"
	const workers = 100
	buckets := make(chan *ratelimit.Bucket, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			bucket, reject := l.CheckLimit(key, ip, true, true)
			if reject {
				t.Error("active user rejected")
			}
			buckets <- bucket
		})
	}
	wg.Wait()
	close(buckets)
	first := <-buckets
	if first == nil || first.Capacity() != 90*125000 {
		t.Fatal("node limit not applied")
	}
	for next := range buckets {
		if first != next {
			t.Fatal("concurrent connections did not share the same speed bucket")
		}
	}
	assertSpeed := func(want int64) {
		t.Helper()
		bucket, reject := l.CheckLimit(key, ip, true, true)
		if reject || bucket == nil || bucket.Capacity() != want*125000 {
			t.Fatalf("expected %d Mbps, got %v, reject=%v", want, bucket, reject)
		}
	}
	if err := l.UpdateDynamicSpeedLimit(t.Name(), user.Uuid, 30, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	assertSpeed(30)
	if err := l.UpdateDynamicSpeedLimit(t.Name(), user.Uuid, 30, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	assertSpeed(90)
	l.UpdateUser(t.Name(), nil, users)
	if _, reject := l.CheckLimit(key, ip, true, true); !reject {
		t.Fatal("deleted user accepted")
	}
	if _, ok := l.SpeedLimiter.Load(key); ok {
		t.Fatal("stale bucket after removal")
	}
	if got, err := l.GetOnlineDevice(); err != nil || len(*got) > 0 {
		t.Fatalf("deleted user still online: %v, err=%v", got, err)
	}
	user.SpeedLimit = 60
	l.UpdateUser(t.Name(), []panel.UserInfo{user}, nil)
	assertSpeed(60)
}

func TestConcurrentChecksAndReports(t *testing.T) {
	Init()
	users := benchUsers(5000)
	l := AddLimiter(t.Name(), &conf.LimitConfig{}, users, nil)
	const active = 500
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range active {
		wg.Go(func() {
			key := format.UserTag(t.Name(), users[i].Uuid)
			ip := fmt.Sprintf("192.0.%d.%d", i/250, i%250+1)
			<-start
			if _, reject := l.CheckLimit(key, ip, true, true); reject {
				t.Errorf("active user %d rejected", i)
			}
		})
	}
	wg.Go(func() {
		<-start
		for i := range 50 {
			l.SetAlive(map[int]int{users[i].Id: 1})
			if err := l.UpdateDynamicSpeedLimit(t.Name(), users[i].Uuid, 10, time.Now().Add(time.Minute)); err != nil {
				t.Error(err)
			}
			l.UpdateUser(t.Name(), users[active:active+1], users[active:active+1])
		}
	})
	seen := make(map[int]bool)
	report := func() {
		current, err := l.GetOnlineDevice()
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range *current {
			if seen[x.UID] {
				t.Fatalf("duplicate uid %d across snapshots", x.UID)
			}
			seen[x.UID] = true
		}
	}
	close(start)
	for range 20 {
		report()
	}
	wg.Wait()
	report()
	if len(seen) != active {
		t.Fatalf("reported %d of %d active users", len(seen), active)
	}
}

func TestSharedNATAndLiveQuota(t *testing.T) {
	Init()
	users := []panel.UserInfo{{Id: 1, Uuid: "a", DeviceLimit: 1}, {Id: 2, Uuid: "b", DeviceLimit: 1}}
	tag := t.Name()
	l := AddLimiter(tag, &conf.LimitConfig{}, users, nil)
	defer DeleteLimiter(tag)
	key := func(name string) string { return format.UserTag(tag, name) }
	const ip = "192.0.2.1"
	if _, reject := l.CheckLimit(key("a"), ip, true, true); reject {
		t.Fatal("initial IP rejected")
	}
	l.GetOnlineDevice()
	l.SetAlive(map[int]int{1: 1, 2: 1})
	if _, reject := l.CheckLimit(key("b"), ip, true, true); !reject {
		t.Fatal("shared NAT reused another user's history")
	}
	if _, reject := l.CheckLimit(key("a"), ip, true, true); reject {
		t.Fatal("original user lost its IP")
	}
	item, _ := l.UserLimitInfo.Load(key("b"))
	live := item.(*UserLimitInfo)
	users[1].DeviceLimit = 2
	users[1].SpeedLimit = 12
	l.UpdateLimits(tag, users[1:])
	bucket, reject := l.CheckLimit(key("b"), ip, true, true)
	if reject || bucket == nil || bucket.Capacity() != 12*125000 {
		t.Fatal("quota did not change")
	}
	live.Wait(8)
	if got := bucket.Available(); got != bucket.Capacity()-8 {
		t.Fatal("old stream ignored new rate", got)
	}
	users[1].SpeedLimit = 0
	l.UpdateLimits(tag, users[1:])
	if err := l.UpdateDynamicSpeedLimit(tag, "b", 3, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if bucket, reject = l.CheckLimit(key("b"), ip, true, true); reject || bucket != nil {
			t.Fatal("dynamic expiry removed unlimited user")
		}
	}
}
