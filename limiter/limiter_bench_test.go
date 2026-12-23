package limiter

import (
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/conf"
)

const benchTag = "[https://panel.example]-anytls:42"

func benchUsers(count int) []panel.UserInfo {
	users := make([]panel.UserInfo, count)
	for i := range users {
		users[i] = panel.UserInfo{Id: i + 1, Uuid: fmt.Sprintf("c0ffee00-0000-4000-8000-%012d", i+1), DeviceLimit: 3}
	}
	return users
}

func BenchmarkLimiter5000Users(b *testing.B) {
	Init()
	users := benchUsers(5000)
	confUnlimited := &conf.LimitConfig{}
	b.Run("Load", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			AddLimiter(benchTag, confUnlimited, users, nil)
		}
	})
	const active = 500
	for _, speed := range []int{0, 100} {
		b.Run(fmt.Sprintf("Check500Active/%dMbps", speed), func(b *testing.B) {
			l := AddLimiter(benchTag, &conf.LimitConfig{SpeedLimit: speed}, users, nil)
			var keys, ips [active]string
			for i := range keys {
				keys[i] = format.UserTag(benchTag, users[i*10].Uuid)
				ips[i] = fmt.Sprintf("192.0.%d.%d", i/250, i%250+1)
				if _, reject := l.CheckLimit(keys[i], ips[i], true, true); reject {
					b.Fatal("rejected warmup")
				}
			}
			var offset atomic.Uint32
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				i := int(offset.Add(37)) % active
				for pb.Next() {
					_, reject := l.CheckLimit(keys[i], ips[i], true, true)
					if reject {
						b.Error("rejected active user")
						return
					}
					i = (i + 1) % active
				}
			})
		})
	}
}
