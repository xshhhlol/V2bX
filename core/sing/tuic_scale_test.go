package sing

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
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

func TestTUICScaleLocal(t *testing.T) {
	const active = 300
	const rounds = 60
	const size = 1024
	const tag = "tuic-local-perf"
	users := scaleUsers(t)
	var servers [16]net.PacketConn
	for i := range servers {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		servers[i] = c
		go func() {
			data := make([]byte, size+1024)
			for {
				n, addr, err := c.ReadFrom(data)
				if err != nil {
					return
				}
				if _, err = c.WriteTo(data[:n], addr); err != nil {
					return
				}
			}
		}()
	}
	cert, key := writeTestCertificate(t)
	orig := filepath.Join(t.TempDir(), "origin.json")
	if err := os.WriteFile(orig, []byte(`{"route":{"rules":[{"action":"sniff"}]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := conf.NewSingConfig()
	cfg.OriginalPath = orig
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
	info := &panel.NodeInfo{Type: "tuic", Security: panel.Tls, Common: &panel.CommonNode{ServerPort: port}, Tuic: &panel.TuicNode{CongestionControl: "cubic"}}
	limiter.Init()
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, users, nil)
	defer limiter.DeleteLimiter(tag)
	if err = l.UpdateRule(&panel.Rules{Regexp: []string{"blocked.example", "192.0.2.10"}, Protocol: []string{"bittorrent"}}); err != nil {
		t.Fatal(err)
	}
	var visits limiter.VisitMonitor
	if err = visits.Update(&panel.VisitRules{Suffixes: []string{"127.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	l.SetVisits(&visits)
	if err = s.AddNode(tag, info, &opts); err != nil {
		t.Fatal(err)
	}
	defer s.DelNode(tag)
	if _, err = s.AddUsers(&vCore.AddUsersParams{Tag: tag, Users: users, NodeInfo: info}); err != nil {
		t.Fatal(err)
	}
	var clients [active]net.PacketConn
	var dest [active]net.Addr
	var data [active][size]byte
	var buf [active][size + 2]byte
	send := func(i, j int) error {
		d := data[i][:]
		if j == 0 {
			d[0] = 0
			d[1] = 1
			binary.BigEndian.PutUint16(d[2:], size-20)
			binary.BigEndian.PutUint32(d[4:], 0x2112A442)
		} else {
			d[0] = 0x51
			d[4] = 0x52
		}
		binary.BigEndian.PutUint32(d[8:], uint32(i))
		binary.BigEndian.PutUint32(d[12:], uint32(j))
		c := clients[i]
		if n, e := c.WriteTo(d, dest[i]); e != nil || n != size {
			return fmt.Errorf("write %d %d: %d %v", i, j, n, e)
		}
		n, addr, e := c.ReadFrom(buf[i][:])
		if e != nil || n != size || !bytes.Equal(buf[i][:n], d) || addr.String() != dest[i].String() {
			return fmt.Errorf("read %d %d: %d %v %v", i, j, n, addr, e)
		}
		return nil
	}
	for i, user := range users[:active] {
		ob, e := tuicout.NewOutbound(s.ctx, s.router, s.logFactory.NewLogger("local-client"), "local-client", option.TUICOutboundOptions{ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(port)}, UUID: user.Uuid, Password: user.Uuid, CongestionControl: "cubic", OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true, ALPN: []string{"h3"}}}})
		if e != nil {
			t.Fatal(e)
		}
		defer ob.(*tuicout.Outbound).InterfaceUpdated(context.Background())
		dest[i] = servers[i%len(servers)].LocalAddr()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		c, e := ob.ListenPacket(ctx, M.SocksaddrFromNet(dest[i]))
		cancel()
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		clients[i] = c
		if e = c.SetReadDeadline(time.Now().Add(4 * time.Second)); e != nil {
			t.Fatal(e)
		}
		if e = send(i, 0); e != nil {
			t.Fatal(e)
		}
	}
	if got := len(visits.Batch()); got != active {
		t.Fatalf("initial visit records=%d", got)
	}
	var wg sync.WaitGroup
	rtts := make([]time.Duration, active*rounds)
	start := make(chan struct{})
	for i := range active {
		if e := clients[i].SetReadDeadline(time.Now().Add(12 * time.Second)); e != nil {
			t.Fatal(e)
		}
		wg.Go(func() {
			<-start
			for j := 1; j <= rounds; j++ {
				t0 := time.Now()
				if err := send(i, j); err != nil {
					t.Error(err)
					return
				}
				rtts[i*rounds+j-1] = time.Since(t0)
			}
		})
	}
	report := scaleAllocations(t)
	t0 := time.Now()
	close(start)
	wg.Wait()
	duration := time.Since(t0)
	report()
	if t.Failed() {
		return
	}
	slices.Sort(rtts)
	const expected = (rounds + 1) * size
	deadline := time.Now().Add(time.Second)
	for _, user := range users[:active] {
		for {
			up, down := s.GetUserTraffic(tag, user.Uuid, false)
			if up == expected && down == expected {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("user=%d up=%d down=%d expected=%d each", user.Id, up, down, expected)
			}
			time.Sleep(time.Millisecond)
		}
	}
	if got := len(visits.Batch()); got != active {
		t.Fatalf("visit records=%d", got)
	}
	t.Logf("TUIC %d users/%d total, %d x %dB measured echoes plus handshake echoes, counts exact, %s, %.1f MiB/s roundtrip payload, p50=%s p95=%s p99=%s", active, len(users), active*rounds, size, duration, float64(active*rounds*size)/(1<<20)/duration.Seconds(), rtts[len(rtts)/2], rtts[len(rtts)*95/100], rtts[len(rtts)*99/100])
}
