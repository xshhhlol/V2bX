package hy2

import (
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/limiter"
	"go.uber.org/zap"
)

func TestHy2TrafficThresholdAndReload(t *testing.T) {
	h, hook, p := trafficTestNode(t, 5000)
	if n, err := h.AddUsers(p); err != nil || n != len(p.Users) {
		t.Fatalf("added %d users: %v", n, err)
	}
	u := p.Users[2222]
	if ok, id := hook.Authenticate(nil, u.Uuid, 0); !ok || id != u.Uuid {
		t.Fatal("authentication failed")
	}
	hook.ReportMinTrafficBytes = 100
	check := func(reset bool, want ...panel.UserTraffic) {
		t.Helper()
		got, err := h.GetUserTrafficSlice(p.Tag, reset)
		if err != nil || len(got) != len(want) || len(want) > 0 && got[0] != want[0] {
			t.Fatalf("got %v (%v), want %v", got, err, want)
		}
	}
	if !hook.LogTraffic(u.Uuid, 80, 20) {
		t.Fatal("traffic rejected")
	}
	check(true)
	hook.LogTraffic(u.Uuid, 1, 0)
	expected := panel.UserTraffic{UID: u.Id, Upload: 81, Download: 20}
	check(false, expected)
	check(true, expected)
	check(true)
	hook.LogTraffic(u.Uuid, 500, 500)
	if err := h.DelUsers([]panel.UserInfo{u}, p.Tag, nil); err != nil {
		t.Fatal(err)
	}
	if ok, _ := hook.Authenticate(nil, u.Uuid, 0); ok {
		t.Fatal("deleted user authenticated")
	}
	p.Users = []panel.UserInfo{{Id: 5300, Uuid: u.Uuid}}
	if _, err := h.AddUsers(p); err != nil {
		t.Fatal(err)
	}
	check(false, panel.UserTraffic{UID: u.Id, Upload: 500, Download: 500})
	check(true, panel.UserTraffic{UID: u.Id, Upload: 500, Download: 500})
	hook.LogTraffic(u.Uuid, 123, 321)
	check(true, panel.UserTraffic{UID: 5300, Upload: 123, Download: 321})
}

func TestHy2TrafficOverLimit(t *testing.T) {
	h, hook, p := trafficTestNode(t, 1)
	if _, err := h.AddUsers(p); err != nil {
		t.Fatal(err)
	}
	u := p.Users[0]
	if !hook.LogTraffic(u.Uuid, 100, 0) {
		t.Fatal("initial traffic rejected")
	}
	// Replace the limiter while the connection still has a traffic counter.
	u.DeviceLimit = 1
	l := limiter.AddLimiter(p.Tag, &conf.LimitConfig{}, []panel.UserInfo{u}, map[int]int{u.Id: 1})
	logger := &serverLogger{Tag: p.Tag, logger: zap.NewNop()}
	peer := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234}
	logger.UDPRequest(peer, u.Uuid, 1, "example.org:443")
	if hook.LogTraffic(u.Uuid, 300, 400) {
		t.Fatal("over-limit traffic accepted after limiter replacement")
	}
	if !hook.LogTraffic(u.Uuid, 0, 75) {
		t.Fatal("over-limit flag was not consumed")
	}
	logger.Connect(peer, u.Uuid, 0)
	l.SetAlive(nil)
	logger.TCPRequest(peer, u.Uuid, "example.org:443")
	if !hook.LogTraffic(u.Uuid, 10, 0) {
		t.Fatal("allowed request did not clear over-limit state")
	}
	got, err := h.GetUserTrafficSlice(p.Tag, true)
	if err != nil || len(got) != 1 || got[0] != (panel.UserTraffic{UID: u.Id, Upload: 110, Download: 75}) {
		t.Fatalf("unexpected accounting %v: %v", got, err)
	}
}

func TestHy2TrafficConcurrentReport(t *testing.T) {
	const active, packets = 500, 100
	h, hook, p := trafficTestNode(t, 5000)
	if _, err := h.AddUsers(p); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	var rejected atomic.Bool
	for _, u := range p.Users[:active] {
		wg.Go(func() {
			<-start
			for range packets {
				if !hook.LogTraffic(u.Uuid, 7, 1200) {
					rejected.Store(true)
				}
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	var totals [active]panel.UserTraffic
	collect := func() {
		users, err := h.GetUserTrafficSlice(p.Tag, true)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range users {
			totals[v.UID-1].Upload += v.Upload
			totals[v.UID-1].Download += v.Download
		}
	}
	close(start)
	for {
		select {
		case <-done:
			collect()
			if rejected.Load() {
				t.Fatal("concurrent traffic rejected")
			}
			for i, v := range totals {
				if v.Upload != 7*packets || v.Download != 1200*packets {
					t.Fatalf("UID %d traffic mismatch: %+v", i+1, v)
				}
			}
			return
		default:
			collect()
			runtime.Gosched()
		}
	}
}
