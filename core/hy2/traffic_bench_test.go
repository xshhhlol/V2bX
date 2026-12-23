package hy2

import (
	"fmt"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/InazumaV/V2bX/limiter"
	"go.uber.org/zap"
)

const trafficTestTag = "[https://panel.example.net]-hysteria2:123"

func trafficTestNode(tb testing.TB, count int) (*Hysteria2, *HookServer, *vCore.AddUsersParams) {
	tb.Helper()
	users := make([]panel.UserInfo, count)
	for i := range users {
		users[i] = panel.UserInfo{Id: i + 1, Uuid: fmt.Sprintf("390d86f3-bfd5-4f07-a2da-%012d", i)}
	}
	limiter.Init()
	limiter.AddLimiter(trafficTestTag, &conf.LimitConfig{}, users, nil)
	tb.Cleanup(func() { limiter.DeleteLimiter(trafficTestTag) })
	hook := &HookServer{Tag: trafficTestTag, logger: zap.NewNop()}
	h := &Hysteria2{
		Hy2nodes: map[string]Hysteria2node{trafficTestTag: {Tag: trafficTestTag, TrafficLogger: hook}},
		Auth:     &V2bX{usersMap: map[string]int{}},
	}
	return h, hook, &vCore.AddUsersParams{Tag: trafficTestTag, Users: users}
}

func BenchmarkHy2UserBatch5000(b *testing.B) {
	h, _, p := trafficTestNode(b, 5000)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := h.AddUsers(p); err != nil {
			b.Fatal(err)
		}
		if err := h.DelUsers(p.Users, p.Tag, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHy2LogTraffic500(b *testing.B) {
	h, hook, p := trafficTestNode(b, 5000)
	if _, err := h.AddUsers(p); err != nil {
		b.Fatal(err)
	}
	active := p.Users[:500]
	for _, u := range active {
		if !hook.LogTraffic(u.Uuid, 1200, 0) {
			b.Fatal("initial traffic rejected")
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			if !hook.LogTraffic(active[i].Uuid, 0, 1200) {
				b.Error("traffic rejected")
				return
			}
			i = (i + 1) % len(active)
		}
	})
}
