package hy2

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/core/v2/server"
	"github.com/juju/ratelimit"
	"go.uber.org/zap"
)

func TestHy2NodeScopedUsers(t *testing.T) {
	h, a, p := trafficTestNode(t, 2)
	shared, onlyA := p.Users[0], p.Users[1]
	b := &HookServer{Tag: "another-node", logger: zap.NewNop()}
	h.Hy2nodes[b.Tag] = Hysteria2node{Tag: b.Tag, TrafficLogger: b}
	q := &vCore.AddUsersParams{Tag: b.Tag, Users: []panel.UserInfo{{Id: 99, Uuid: shared.Uuid}}}
	limiter.AddLimiter(b.Tag, &conf.LimitConfig{}, q.Users, nil)
	defer limiter.DeleteLimiter(b.Tag)
	for _, params := range []*vCore.AddUsersParams{p, q} {
		if err := h.ApplyUsers(params, nil); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _ := b.Authenticate(nil, onlyA.Uuid, 0); ok {
		t.Fatal("cross-node authentication")
	}
	if !a.LogTraffic(shared.Uuid, 10, 30) || !b.LogTraffic(shared.Uuid, 20, 40) {
		t.Fatal("traffic rejected")
	}
	if err := h.DelUsers([]panel.UserInfo{shared}, a.Tag, nil); err != nil {
		t.Fatal(err)
	}
	if a.LogTraffic(shared.Uuid, 1, 2) {
		t.Fatal("deleted account accepted traffic")
	}
	if ok, _ := b.Authenticate(nil, shared.Uuid, 0); !ok {
		t.Fatal("unrelated node lost its user")
	}
	for tag, expected := range map[string]panel.UserTraffic{a.Tag: {UID: shared.Id, Upload: 10, Download: 30}, b.Tag: {UID: 99, Upload: 20, Download: 40}} {
		got, err := h.GetUserTrafficSlice(tag, true)
		if err != nil || len(got) != 1 || got[0] != expected {
			t.Fatalf("%s: %+v, %v", tag, got, err)
		}
	}
}

func TestHy2RotationDrainAndLateEvents(t *testing.T) {
	h, hook, p := trafficTestNode(t, 1)
	hook.ReportMinTrafficBytes = 1000
	u := p.Users[0]
	if err := h.ApplyUsers(p, nil); err != nil {
		t.Fatal(err)
	}
	var disconnected atomic.Int32
	session := func(user string) *server.AuthenticatedSession {
		t.Helper()
		s := hook.AuthenticateSession(nil, user, 0, func() { disconnected.Add(1) })
		if s == nil {
			t.Fatal("authentication failed")
		}
		return s
	}
	first := session(u.Uuid)
	if err := h.ApplyUsers(p, p.Users); err != nil {
		t.Fatal(err)
	}
	if disconnected.Load() != 0 || !first.TrafficLogger.LogTraffic(u.Uuid, 11, 12) {
		t.Fatal("unchanged user disconnected")
	}
	stopped := session(u.Uuid)
	stopped.Release()
	rotated := panel.UserInfo{Id: u.Id, Uuid: "rotated"}
	p.Users = []panel.UserInfo{rotated}
	if err := h.ApplyUsers(p, []panel.UserInfo{u}); err != nil {
		t.Fatal(err)
	}
	first.Release()
	if disconnected.Load() != 1 || first.TrafficLogger.LogTraffic(u.Uuid, 1, 2) {
		t.Fatal("old session retained access")
	}
	l, _ := limiter.GetLimiter(p.Tag)
	l.UpdateUser(p.Tag, p.Users, []panel.UserInfo{u})
	second := session(rotated.Uuid)
	if !second.TrafficLogger.LogTraffic(rotated.Uuid, 13, 14) {
		t.Fatal("rotated user rejected")
	}
	for _, reset := range []bool{false, true} {
		got, _ := h.GetUserTrafficSlice(p.Tag, reset)
		if len(got) != 1 || got[0] != (panel.UserTraffic{UID: u.Id, Upload: 24, Download: 26}) {
			t.Fatalf("retired bytes: %+v", got)
		}
	}
	if !hook.LogTraffic(rotated.Uuid, 1, 2) {
		t.Fatal("live user rejected")
	}
	if got, _ := h.GetUserTrafficSlice(p.Tag, true); len(got) != 0 {
		t.Fatalf("below threshold traffic: %+v", got)
	}
	if got := h.DrainUserTraffic(p.Tag); len(got) != 1 || got[0] != (panel.UserTraffic{UID: u.Id, Upload: 1, Download: 2}) {
		t.Fatalf("drain: %+v", got)
	}
	if disconnected.Load() != 2 || sessionStillActive(hook, rotated.Uuid) || len(h.DrainUserTraffic(p.Tag)) != 0 {
		t.Fatal("drain was not terminal and idempotent")
	}
	second.Release()
	limiter.DeleteLimiter(p.Tag)
	(&serverLogger{Tag: p.Tag, logger: zap.NewNop()}).Connect(&net.UDPAddr{}, rotated.Uuid, 0)
}

func sessionStillActive(hook *HookServer, id string) bool {
	ok, _ := hook.Authenticate(nil, id, 0)
	return ok || hook.LogTraffic(id, 1, 1)
}

func TestHy2ConcurrentReassignment(t *testing.T) {
	h, hook, p := trafficTestNode(t, 1)
	if err := h.ApplyUsers(p, nil); err != nil {
		t.Fatal(err)
	}
	u := p.Users[0]
	old := hook.AuthenticateSession(nil, u.Uuid, 0, func() {})
	defer old.Release()
	if !old.TrafficLogger.LogTraffic(u.Uuid, 1, 1) {
		t.Fatal("traffic rejected")
	}
	var accepted atomic.Int64
	accepted.Add(1)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 5000 {
				if !old.TrafficLogger.LogTraffic(u.Uuid, 1, 1) {
					return
				}
				accepted.Add(1)
			}
		})
	}
	p.Users = []panel.UserInfo{{Id: 2, Uuid: u.Uuid}}
	if err := h.ApplyUsers(p, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.DelUsers([]panel.UserInfo{u}, p.Tag, nil); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if old.TrafficLogger.LogTraffic(u.Uuid, 99, 99) || !hook.LogTraffic(u.Uuid, 3, 4) {
		t.Fatal("wrong session owner")
	}
	got := h.DrainUserTraffic(p.Tag)
	want := map[int]panel.UserTraffic{u.Id: {UID: u.Id, Upload: accepted.Load(), Download: accepted.Load()}, 2: {UID: 2, Upload: 3, Download: 4}}
	for _, item := range got {
		if item != want[item.UID] {
			t.Fatalf("bad attribution: %+v want %+v", got, want)
		}
		delete(want, item.UID)
	}
	if len(want) != 0 {
		t.Fatalf("missing traffic: %+v", want)
	}
}

func TestHy2RevokesLiveConnection(t *testing.T) {
	h, hook, p := trafficTestNode(t, 1)
	if err := h.ApplyUsers(p, nil); err != nil {
		t.Fatal(err)
	}
	certs := httptest.NewTLSServer(http.NotFoundHandler())
	certs.Close()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.NewServer(&server.Config{Conn: pc, TLSConfig: server.TLSConfig{Certificates: certs.TLS.Certificates}, Authenticator: hook, TrafficLogger: hook})
	if err != nil {
		pc.Close()
		t.Fatal(err)
	}
	defer s.Close()
	go s.Serve()
	config := &client.Config{ServerAddr: pc.LocalAddr(), Auth: p.Users[0].Uuid, TLSConfig: client.TLSConfig{InsecureSkipVerify: true}}
	c, _, err := client.NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	stream, err := c.TCP(origin.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	dst, err := origin.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if err := stream.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Add a rate to a TCP stream that was established without one. The
	// existing connection must use this bucket without re-authentication.
	l, err := limiter.GetLimiter(p.Tag)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.UpdateDynamicSpeedLimit(p.Tag, p.Users[0].Uuid, 1, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	value, ok := l.SpeedLimiter.Load(format.UserTag(p.Tag, p.Users[0].Uuid))
	if !ok {
		t.Fatal("missing dynamic limit")
	}
	bucket := value.(*ratelimit.Bucket)
	if err := dst.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(dst, make([]byte, 7)); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(stream, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	if used := bucket.Capacity() - bucket.Available(); used != 12 {
		t.Fatalf("expected rate charges for 7 upload + 5 download bytes, got %d", used)
	}
	// Removing the rate must detach the live stream from that bucket.
	if err := l.UpdateDynamicSpeedLimit(p.Tag, p.Users[0].Uuid, 0, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.Write([]byte("again")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(stream, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	if used := bucket.Capacity() - bucket.Available(); used > 12 {
		t.Fatalf("stale rate still charged: %d", used)
	}
	if err := h.DelUsers(p.Users, p.Tag, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Read(make([]byte, 1)); err == nil {
		t.Fatal("stream survived deletion")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("stale idle stream timed out instead of being revoked")
	}
	if c2, _, err := client.NewClient(config); err == nil {
		c2.Close()
		t.Fatal("deleted user authenticated")
	}
	if got, _ := h.GetUserTrafficSlice(p.Tag, true); len(got) != 1 || got[0].Download != 10 || got[0].Upload != 7 {
		t.Fatalf("retired traffic: %+v", got)
	}
}

func TestHy2DeviceAdmissionIsPerSession(t *testing.T) {
	h, hook, p := trafficTestNode(t, 1)
	u := p.Users[0]
	u.DeviceLimit = 1
	l, err := limiter.GetLimiter(p.Tag)
	if err != nil {
		t.Fatal(err)
	}
	l.UpdateLimits(p.Tag, []panel.UserInfo{u})
	if err := h.ApplyUsers(p, nil); err != nil {
		t.Fatal(err)
	}
	allowed := &net.UDPAddr{IP: net.ParseIP("192.0.2.4"), Port: 10001}
	blocked := &net.UDPAddr{IP: net.ParseIP("192.0.2.5"), Port: 10002}
	s := hook.AuthenticateSession(allowed, u.Uuid, 0, func() { t.Error("accepted connection was closed") })
	if s == nil {
		t.Fatal("first device was not admitted")
	}
	defer s.Release()
	checkOnline := func() {
		t.Helper()
		online, err := l.GetOnlineDevice()
		if err != nil || len(*online) != 1 || (*online)[0] != (panel.OnlineUser{UID: u.Id, IP: allowed.IP.String()}) {
			t.Fatalf("wrong online devices: %+v, %v", online, err)
		}
	}
	checkOnline()
	l.SetAlive(map[int]int{u.Id: 1})
	if other := hook.AuthenticateSession(blocked, u.Uuid, 0, func() {}); other != nil {
		other.Release()
		t.Fatal("second source admitted above device limit")
	}
	logger := &serverLogger{Tag: p.Tag, logger: zap.NewNop(), sessionAdmission: true}
	logger.TCPRequest(allowed, u.Uuid, "127.0.0.1:80")
	checkOnline()
	logger.UDPRequest(allowed, u.Uuid, 1, "127.0.0.1:53")
	checkOnline()
	// Even an old direct caller publishing a reject must not affect the
	// allowed session. Only a direct logger consumes that legacy flag.
	legacy := &serverLogger{Tag: p.Tag, logger: zap.NewNop()}
	legacy.Connect(blocked, u.Uuid, 0)
	if !s.TrafficLogger.LogTraffic(u.Uuid, 17, 23) {
		t.Fatal("rejection spilled into an admitted connection")
	}
	if hook.LogTraffic(u.Uuid, 1, 1) {
		t.Fatal("direct caller lost its rejection")
	}
	reconnect := hook.AuthenticateSession(allowed, u.Uuid, 0, func() {})
	if reconnect == nil {
		t.Fatal("previously active source lost access")
	}
	reconnect.Release()
	checkOnline()
}
