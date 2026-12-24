package sing

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/sagernet/sing-box/option"
	tuicout "github.com/sagernet/sing-box/protocol/tuic"
	M "github.com/sagernet/sing/common/metadata"
)

func TestTagScopedAccounting(t *testing.T) {
	s := &Sing{users: &UserMap{uidMap: make(map[string]map[string]int), retired: make(map[string]map[int][2]int64)}, hookServer: &HookServer{}, nodeReportMinTrafficBytes: map[string]int64{"a": 2000}}
	users := []panel.UserInfo{{Id: 1, Uuid: "shared"}}
	s.indexUsers(&vCore.AddUsersParams{Tag: "a", Users: users})
	s.indexUsers(&vCore.AddUsersParams{Tag: "b", Users: []panel.UserInfo{{Id: 2, Uuid: "shared"}}})
	s.hookServer.trafficCounter("a").Tx("shared", 123)
	s.hookServer.trafficCounter("b").Rx("shared", 456)
	s.retireUsers("a", users)
	s.indexUsers(&vCore.AddUsersParams{Tag: "a", Users: []panel.UserInfo{{Id: 3, Uuid: "shared"}}})
	s.hookServer.trafficCounter("a").Tx("shared", 789)
	for _, tag := range []string{"a", "b"} {
		got, err := s.GetUserTrafficSlice(tag, true)
		if err != nil || len(got) != 1 {
			t.Fatal(tag, got, err)
		}
		if tag == "a" && (got[0].UID != 1 || got[0].Upload != 123) || tag == "b" && (got[0].UID != 2 || got[0].Download != 456) {
			t.Fatal("bad attribution", tag, got)
		}
	}
	if records := s.DrainUserTraffic("a"); len(records) != 1 || records[0].UID != 3 || records[0].Upload != 789 {
		t.Fatal(records)
	}
	if len(s.DrainUserTraffic("a")) > 0 {
		t.Fatal("double drain")
	}
}

func TestTUICAccountRotation(t *testing.T) {
	for _, cc := range []string{"cubic", "new_reno", "bbr"} {
		t.Run(cc, func(t *testing.T) { testTUICAccountRotation(t, cc) })
	}
}

func testTUICAccountRotation(t *testing.T, cc string) {
	const tag = "tuic-rotation"
	cert, key := writeTestCertificate(t)
	echo := M.ParseSocksaddr(startEchoServer(t))
	cfg := conf.NewSingConfig()
	cfg.LogConfig.Level = "error"
	vc, err := New(&conf.CoreConfig{Type: "sing", SingConfig: cfg})
	if err != nil {
		t.Fatal(err)
	}
	s := vc.(*Sing)
	if err = s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	reserve, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserve.LocalAddr().(*net.UDPAddr).Port
	reserve.Close()
	var opts conf.Options
	raw := fmt.Sprintf(`{"Core":"sing","ListenIP":"127.0.0.1","CertConfig":{"CertMode":"file","CertFile":%q,"KeyFile":%q}}`, cert, key)
	if err = json.Unmarshal([]byte(raw), &opts); err != nil {
		t.Fatal(err)
	}
	info := &panel.NodeInfo{Type: "tuic", Security: panel.Tls, Common: &panel.CommonNode{ServerPort: port}, Tuic: &panel.TuicNode{CongestionControl: cc}}
	old := panel.UserInfo{Id: 1, Uuid: "c0ffee00-0000-4000-8000-000000000001"}
	stable := panel.UserInfo{Id: 2, Uuid: "c0ffee00-0000-4000-8000-000000000002"}
	fresh := panel.UserInfo{Id: 1, Uuid: "c0ffee00-0000-4000-8000-000000000003"}
	users := []panel.UserInfo{old, stable}
	limiter.Init()
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, users, nil)
	defer limiter.DeleteLimiter(tag)
	if err = s.AddNode(tag, info, &opts); err != nil {
		t.Fatal(err)
	}
	defer s.DelNode(tag)
	if _, err = s.AddUsers(&vCore.AddUsersParams{Tag: tag, Users: users, NodeInfo: info}); err != nil {
		t.Fatal(err)
	}
	client := func(user panel.UserInfo, mode string) *tuicout.Outbound {
		ob, e := tuicout.NewOutbound(s.ctx, s.router, s.logFactory.NewLogger("loopback"), "loopback", option.TUICOutboundOptions{ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(port)}, UDPRelayMode: mode, UUID: user.Uuid, Password: user.Uuid, CongestionControl: cc, OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true, ALPN: []string{"h3"}}}})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { ob.(*tuicout.Outbound).InterfaceUpdated(context.Background()) })
		return ob.(*tuicout.Outbound)
	}
	dial := func(user panel.UserInfo) net.Conn {
		ob := client(user, "")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, e := ob.DialContext(ctx, "tcp", echo)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	check := func(conn net.Conn) {
		t.Helper()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, e := conn.Write([]byte("account")); e != nil {
			t.Fatal(e)
		}
		var b [7]byte
		if _, e := io.ReadFull(conn, b[:]); e != nil || string(b[:]) != "account" {
			t.Fatal(e, string(b[:]))
		}
	}
	a, b := dial(old), dial(stable)
	check(a)
	check(b)
	if err = s.ApplyUsers(&vCore.AddUsersParams{Tag: tag, NodeInfo: info, Users: []panel.UserInfo{fresh}}, []panel.UserInfo{old}); err != nil {
		t.Fatal(err)
	}
	l.UpdateUser(tag, []panel.UserInfo{fresh}, []panel.UserInfo{old})
	a.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [16]byte
	if _, e := a.Read(buf[:]); e == nil {
		t.Fatal("removed stream still open")
	} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
		t.Fatal("did not close stream")
	}
	check(b)
	check(dial(fresh))
	udp, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	go func() {
		packet := make([]byte, 8192)
		for {
			n, addr, err := udp.ReadFrom(packet)
			if err != nil {
				return
			}
			if _, err = udp.WriteTo(packet[:n], addr); err != nil {
				return
			}
		}
	}()
	for _, mode := range []string{"native", "quic"} {
		ob := client(fresh, mode)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, e := ob.ListenPacket(ctx, M.SocksaddrFromNet(udp.LocalAddr()))
		cancel()
		if e != nil {
			t.Fatal(e)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		for _, size := range []int{512, 4096} {
			data := bytes.Repeat([]byte{0x51}, size)
			if _, e := conn.WriteTo(data, udp.LocalAddr()); e != nil {
				t.Fatal(mode, e)
			}
			var buf [8192]byte
			n, _, e := conn.ReadFrom(buf[:])
			if e != nil || !bytes.Equal(data, buf[:n]) {
				t.Fatal(mode, n, e)
			}
		}
	}
	const want = 14 + 2*(512+4096)
	// Delivery may finish before the final copy callback.
	for deadline := time.Now().Add(2 * time.Second); ; {
		rows, err := s.GetUserTrafficSlice(tag, false)
		if err != nil {
			t.Fatal(err)
		}
		var got int64
		for _, row := range rows {
			if row.UID == 1 {
				got += row.Download
			}
		}
		if got >= want || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	totals := map[int]int64{}
	for _, row := range s.DrainUserTraffic(tag) {
		totals[row.UID] += row.Download
	}
	if totals[1] != want || totals[2] != 14 {
		t.Fatal("lost traffic across rotation", totals)
	}
}
