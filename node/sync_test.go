package node

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/common/task"
	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/InazumaV/V2bX/limiter"
)

type syncCore struct {
	vCore.Core
	fail       bool
	adds, dels int
	sample     []panel.UserTraffic
}

func (s *syncCore) AddUsers(p *vCore.AddUsersParams) (int, error) {
	s.adds++
	if s.fail {
		s.fail = false
		return 0, errors.New("unavailable")
	}
	return len(p.Users), nil
}
func (s *syncCore) DelUsers(users []panel.UserInfo, tag string, n *panel.NodeInfo) error {
	s.dels += len(users)
	return nil
}
func (s *syncCore) GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error) {
	sample := s.sample
	if reset {
		s.sample = nil
	}
	return sample, nil
}

func TestSyncController(t *testing.T) {
	const tag = "test"
	var step atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := step.Load()
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/config":
			pull := 30
			if n > 0 {
				pull = 60
			}
			fmt.Fprintf(w, `{"server_port":443,"base_config":{"pull_interval":%d,"push_interval":60}}`, pull)
		case "/api/v1/server/UniProxy/user":
			etag := fmt.Sprintf("v%d", n)
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(304)
				return
			}
			w.Header().Set("ETag", etag)
			switch n {
			case 1:
				io.WriteString(w, `{"users":[{"id":1,"uuid":"a","device_limit":2},{"id":2,"uuid":"b"}]}`)
			case 2, 3:
				io.WriteString(w, `{"users":[{"id":1,"uuid":"a","device_limit":1,"speed_limit":55,"alive_ip":2},{"id":2,"uuid":"b"}]}`)
			case 4:
				io.WriteString(w, `{"users":[]}`)
			default:
				t.Error("unexpected step")
			}
		case "/api/v1/server/UniProxy/alivelist":
			if n == 3 {
				w.WriteHeader(503)
				return
			}
			io.WriteString(w, `{"alive":{}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()
	api, _ := panel.New(&conf.ApiConfig{APIHost: server.URL, NodeType: "anytls", NodeID: 1})
	info, err := api.GetNodeInfo()
	if err != nil {
		t.Fatal(err)
	}
	api.ConfirmNode(info)
	core := &syncCore{fail: true}
	c := NewController(core, api, &conf.Options{})
	c.tag, c.info = tag, info
	c.nodeInfoMonitorPeriodic = &task.Task{Interval: info.PullInterval}
	c.userList = []panel.UserInfo{{Id: 1, Uuid: "a", DeviceLimit: 2}}
	limiter.Init()
	c.limiter = limiter.AddLimiter(c.tag, &conf.LimitConfig{}, c.userList, nil)
	defer limiter.DeleteLimiter(c.tag)
	check := func() {
		t.Helper()
		if e := c.syncNode(); e != nil {
			t.Fatal(e)
		}
	}
	step.Store(1)
	if c.syncNode() == nil {
		t.Fatal("transient failure not returned")
	}
	check()
	check()
	if core.adds != 2 || len(c.userList) != 2 || c.nodeInfoMonitorPeriodic.Interval != time.Minute {
		t.Fatal("users not retried or timers not updated")
	}
	step.Store(2)
	check()
	check()
	key := format.UserTag(c.tag, "a")
	u, _ := c.limiter.UserLimitInfo.Load(key)
	quota := u.(*limiter.UserLimitInfo)
	if quota.DeviceLimit != 1 || quota.SpeedLimit != 55 || core.adds != 2 || core.dels != 0 || c.limiter.AliveList[1] != 2 {
		t.Fatalf("quota or live count not updated %d %d", quota.DeviceLimit, quota.SpeedLimit)
	}
	step.Store(3)
	check()
	check()
	if c.limiter.AliveList[1] != 2 {
		t.Fatal("503 lost counts")
	}
	c.aliveAt = time.Now().Add(-3 * time.Minute)
	check()
	if len(c.limiter.AliveList) != 0 {
		t.Fatal("stale counts not expired")
	}
	step.Store(4)
	check()
	check()
	if len(c.userList) != 0 || core.dels != 2 {
		t.Fatal("valid empty list ignored")
	}
}

func TestTrafficRetryAndOnlineThreshold(t *testing.T) {
	var mu sync.Mutex
	var batches []panel.ReportBatch
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/server/UniProxy/alive" {
			w.WriteHeader(503)
			return
		}
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		batches = append(batches, panel.ReportBatch{ID: r.Header.Get("X-Report-ID"), Body: data})
		switch len(batches) {
		case 1:
			w.WriteHeader(503)
		case 2:
			io.WriteString(w, `{"data":false}`)
		default:
			io.WriteString(w, `{"data":true}`)
		}
	}))
	defer srv.Close()
	cli, e := panel.New(&conf.ApiConfig{APIHost: srv.URL, NodeType: "tuic", NodeID: 1})
	if e != nil {
		t.Fatal(e)
	}
	if cli.ReportNodeOnlineUsers(&map[int][]string{}) == nil {
		t.Fatal("online HTTP error ignored")
	}
	core := &syncCore{sample: []panel.UserTraffic{{UID: 1, Upload: 2000, Download: 5000}}}
	c := NewController(core, cli, &conf.Options{})
	limiter.Init()
	c.limiter = limiter.AddLimiter(t.Name(), &conf.LimitConfig{}, nil, nil)
	defer limiter.DeleteLimiter(t.Name())
	c.reportUserTrafficTask()
	core.sample = []panel.UserTraffic{{UID: 1, Upload: 20}}
	c.reportUserTrafficTask()
	core.sample = []panel.UserTraffic{{UID: 1, Upload: 30, Download: 40}}
	c.reportUserTrafficTask()
	mu.Lock()
	defer mu.Unlock()
	if len(batches) != 4 || len(batches[0].ID) != 32 || batches[0].ID == batches[3].ID || string(batches[0].Body) != `{"1":[2000,5000]}` || string(batches[3].Body) != `{"1":[50,40]}` {
		t.Fatalf("bad batches %v", batches)
	}
	for _, b := range batches[1:3] {
		if b.ID != batches[0].ID || !bytes.Equal(b.Body, batches[0].Body) {
			t.Fatal("retry changed batch")
		}
	}
	if c.pending.ID != "" || c.queued != nil {
		t.Fatal("acknowledged batch retained")
	}
	ips := []panel.OnlineUser{{UID: 1, IP: "a"}, {UID: 2, IP: "b"}, {UID: 3, IP: "c"}}
	traffic := []panel.UserTraffic{{UID: 1, Upload: 199999}, {UID: 2, Download: 200000}}
	if got := onlineUsers(ips, traffic, 200000); len(got) != 1 || !slices.Equal(got[2], []string{"b"}) {
		t.Fatal(got)
	}
	if got := onlineUsers(ips, nil, 0); len(got) != 3 {
		t.Fatal(got)
	}
}

func TestDynamicSampleWindows(t *testing.T) {
	core := &syncCore{sample: []panel.UserTraffic{{UID: 1, Upload: 80}}}
	c := NewController(core, nil, &conf.Options{})
	c.LimitConfig.DynamicSpeedLimitConfig = &conf.DynamicSpeedLimitConfig{Traffic: 100, SpeedLimit: 5, ExpireTime: 5}
	c.traffic = map[int]int64{}
	c.userList = []panel.UserInfo{{Id: 1, Uuid: "a"}}
	limiter.Init()
	c.tag = t.Name()
	c.limiter = limiter.AddLimiter(c.tag, &conf.LimitConfig{}, c.userList, nil)
	defer limiter.DeleteLimiter(c.tag)
	speed := func() int64 {
		b, _ := c.limiter.CheckLimit(format.UserTag(c.tag, "a"), "", false, false)
		if b == nil {
			return 0
		}
		return b.Capacity()
	}
	c.SpeedChecker()
	c.queueTraffic(core.sample)
	core.sample = []panel.UserTraffic{{UID: 1, Download: 50}}
	c.SpeedChecker()
	if speed() != 0 {
		t.Fatal("counted the last sample twice")
	}
	core.sample[0].Download += 100
	c.SpeedChecker()
	if speed() != 5*125000 {
		t.Fatal("dynamic rate not applied")
	}
}

type lifecycleCore struct {
	syncCore
	removed int
}

func (s *lifecycleCore) AddNode(string, *panel.NodeInfo, *conf.Options) error { return nil }
func (s *lifecycleCore) DelNode(string) error                                 { s.removed++; return nil }
func (s *lifecycleCore) DrainUserTraffic(tag string) []panel.UserTraffic {
	sample, _ := s.GetUserTrafficSlice(tag, true)
	return sample
}

func TestControllerShutdownFlush(t *testing.T) {
	var posted atomic.Int32
	var saved atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/config":
			io.WriteString(w, `{"server_port":443,"base_config":{"pull_interval":600,"push_interval":600}}`)
		case "/api/v1/server/UniProxy/user":
			io.WriteString(w, `{"users":[{"id":1,"uuid":"a"}]}`)
		case "/api/v1/server/UniProxy/alivelist":
			io.WriteString(w, `{"alive":{}}`)
		case "/api/v1/server/UniProxy/visitRule":
			io.WriteString(w, `{"suffixes":[],"keywords":[],"regexes":[]}`)
		case "/api/v1/server/UniProxy/push":
			payload, _ := io.ReadAll(r.Body)
			if string(payload) != `{"1":[42,0]}` || r.Header.Get("X-Report-ID") == "" {
				t.Errorf("final report %s", payload)
			}
			id := r.Header.Get("X-Report-ID")
			if posted.Add(1) == 1 {
				saved.Store(id)
				w.WriteHeader(503)
				return
			}
			if id != saved.Load() {
				t.Error("reload assigned a new report ID")
			}
			io.WriteString(w, `{"data":true}`)
		default:
			t.Errorf("unexpected %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	limiter.Init()
	host := New()
	engine := &lifecycleCore{}
	engine.sample = []panel.UserTraffic{{UID: 1, Upload: 42}}
	cfg := conf.NodeConfig{ApiConfig: conf.ApiConfig{APIHost: srv.URL, NodeType: "anytls", NodeID: 1}}
	cfg.Options.CertConfig = &conf.CertConfig{CertMode: "none"}
	if err := host.Start([]conf.NodeConfig{cfg}, engine); err != nil {
		t.Fatal(err)
	}
	host.Close()
	if posted.Load() != 1 || engine.removed != 1 || len(host.outstanding) != 1 {
		t.Fatal("missing final report or shutdown", posted.Load(), engine.removed)
	}
	if err := host.Start([]conf.NodeConfig{cfg}, engine); err != nil {
		t.Fatal(err)
	}
	host.controllers[0].reportUserTrafficTask()
	host.Close()
	if posted.Load() != 2 || engine.removed != 2 || len(host.outstanding) != 0 {
		t.Fatal("pending counters did not survive reload", posted.Load(), engine.removed)
	}
}

func TestDuplicatePanelIdentity(t *testing.T) {
	users := []panel.UserInfo{{Id: 1, Uuid: "abcdef00-0000-4000-8000-000000000001"}, {Id: 2, Uuid: "ABCDEF00-0000-4000-8000-000000000001"}}
	if validateAccounts("tuic", users) == nil {
		t.Fatal("accepted duplicate TUIC credential")
	}
	users[1].Uuid = users[0].Uuid
	if validateAccounts("anytls", users) == nil {
		t.Fatal("accepted duplicate credential")
	}
	deleted, added, limits := compareUserList(users[:1], users[1:])
	if len(deleted) != 1 || len(added) != 1 || len(limits) != 0 {
		t.Fatal("missed reassigned UID")
	}
}
