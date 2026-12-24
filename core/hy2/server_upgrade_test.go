package hy2

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/outbounds"
	"github.com/spf13/viper"
	"go.uber.org/zap"
)

func TestHy2ACLCompatibility(t *testing.T) {
	limiter.Init()
	n := &Hysteria2node{Tag: "hy2-acl", Logger: zap.NewNop()}
	limiter.AddLimiter(n.Tag, &conf.LimitConfig{}, nil, nil)
	defer limiter.DeleteLimiter(n.Tag)
	const dest = "127.0.0.1:53"
	info := &server.RequestInfo{AuthID: "alice", ClientAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9001}}
	dir := t.TempDir()
	legacy := filepath.Join(dir, "legacy.txt")
	rules := filepath.Join(dir, "rules.yaml")
	if err := os.WriteFile(legacy, []byte("reject(127.0.0.1,udp/0-53)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rules, []byte("- legacyFile: "+legacy+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, acl := range map[string]serverConfigACL{
		"inline":    {Inline: []string{"reject(127.0.0.1,udp/0-53)"}},
		"file":      {File: legacy},
		"rulesFile": {RulesFile: rules},
		"mixed":     {Rules: []serverConfigACLRule{{Legacy: "reject(127.0.0.1,udp/0-53)"}, {Outbound: "direct"}}},
	} {
		t.Run(name, func(t *testing.T) {
			ob, err := n.getOutboundConfig(&serverConfig{ACL: acl})
			if err != nil {
				t.Fatal(err)
			}
			if err := ob.CheckUDP(info, dest); err == nil {
				t.Fatal("expected an ACL rejection")
			}
			if err := ob.CheckUDP(info, "127.0.0.1:54"); err != nil {
				t.Fatalf("legacy range leaked past its upper endpoint: %v", err)
			}
		})
	}
	var cfg serverConfig
	v := viper.New()
	v.SetConfigType("yaml")
	if err := v.ReadConfig(strings.NewReader(`acl:
  rules:
    - outbound: reject
      match: 'auth.id == "alice" && client.ip == "127.0.0.1"'
    - outbound: direct`)); err != nil {
		t.Fatal(err)
	}
	if err := v.Unmarshal(&cfg); err != nil {
		t.Fatal(err)
	}
	ob, err := n.getOutboundConfig(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := ob.CheckUDP(info, dest); err == nil {
		t.Fatal("auth and peer were not forwarded on subsequent UDP destinations")
	}
	if conn, err := ob.UDP(info, dest); err == nil {
		conn.Close()
		t.Fatal("auth and peer were not forwarded on initial UDP destination")
	}
	for _, allowed := range []*server.RequestInfo{
		{AuthID: "bob", ClientAddr: info.ClientAddr},
		{AuthID: "alice", ClientAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 9001}},
	} {
		if err := ob.CheckUDP(allowed, dest); err != nil {
			t.Fatalf("ACL decision reused across identities: %v", err)
		}
	}
	cfg.ACL.File = legacy
	if _, err := n.getOutboundConfig(&cfg); err == nil {
		t.Fatal("accepted contradictory policy sources")
	}
}

type hy2TestResolver struct {
	outbounds.PluggableOutbound
	calls int
}

func (r *hy2TestResolver) CheckUDP(a *outbounds.AddrEx) error {
	r.calls++
	a.ResolveInfo = &outbounds.ResolveInfo{IPv4: net.IPv4(192, 0, 2, byte(r.calls))}
	return nil
}

type hy2TestOutbound struct {
	outbounds.PluggableOutbound
	w *hy2TestWriter
}

func (o *hy2TestOutbound) UDP(a *outbounds.AddrEx) (outbounds.UDPConn, error) {
	return o.w, nil
}

type hy2TestWriter struct {
	outbounds.UDPConn
	writes int
	ip     string
}

func (w *hy2TestWriter) WriteTo(b []byte, a *outbounds.AddrEx) (int, error) {
	w.writes++
	w.ip = a.Host
	return len(b), nil
}

func TestHy2CheckedUDPReusesDNSButRechecksRules(t *testing.T) {
	limiter.Init()
	const tag = "hy2-resolve"
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, nil, nil)
	defer limiter.DeleteLimiter(tag)
	update := func(ip string) {
		t.Helper()
		if err := l.UpdateRule(&panel.Rules{Regexp: []string{ip}}); err != nil {
			t.Fatal(err)
		}
	}
	update("192.0.2.200")
	r := new(hy2TestResolver)
	w := new(hy2TestWriter)
	e := &checkedEgress{tag: tag, resolver: r, PluggableOutbound: &hy2TestOutbound{w: w}}
	conn, err := e.UDP(&outbounds.AddrEx{Host: "a.example", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host    string
		port    uint16
		blocked bool
		lookups int
	}{
		{"a.example", 443, false, 1},
		{"a.example", 443, false, 1},
		{"a.example", 443, true, 1},
		{"a.example", 443, false, 1},
		{"b.example", 443, false, 2},
		{"b.example", 8443, false, 3},
		{"a.example", 443, false, 4},
	} {
		if tc.blocked {
			update("192.0.2.1")
		} else {
			update("192.0.2.200")
		}
		before := w.writes
		_, err := conn.WriteTo([]byte{1}, &outbounds.AddrEx{Host: tc.host, Port: tc.port})
		if (err != nil) != tc.blocked || (w.writes == before) != tc.blocked {
			t.Fatalf("unexpected policy decision for %+v, err=%v", tc, err)
		}
		if r.calls != tc.lookups || w.ip != "192.0.2."+strconv.Itoa(tc.lookups) {
			t.Fatalf("wrong target for %+v, calls=%d target=%s", tc, r.calls, w.ip)
		}
	}
}

func TestHy2StaticMasqueradeConnect(t *testing.T) {
	n := &Hysteria2node{Logger: zap.NewNop()}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"file", "string"} {
		c := &serverConfig{}
		c.Masquerade.Type = kind
		c.Masquerade.File.Dir = dir
		c.Masquerade.String.Content = "ok"
		handler, err := n.getMasqHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		for method, want := range map[string]int{http.MethodConnect: http.StatusMethodNotAllowed, http.MethodGet: http.StatusOK} {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(method, "/", nil))
			if w.Code != want {
				t.Fatalf("%s %s returned %d, want %d", kind, method, w.Code, want)
			}
		}
	}
}

func TestHy2ServerTransportSettings(t *testing.T) {
	n := &Hysteria2node{}
	cfg, err := n.getQUICConfig(&serverConfig{QUIC: serverConfigQUIC{
		InitStreamReceiveWindow: 1 << 20, InitConnectionReceiveWindow: 4 << 20, DisablePathMTUDiscovery: true,
	}})
	if err != nil || cfg.InitialStreamReceiveWindow != 1<<20 || cfg.InitialConnectionReceiveWindow != 4<<20 || !cfg.DisablePathMTUDiscovery {
		t.Fatalf("invalid QUIC settings: %+v, %v", cfg, err)
	}
	info := &panel.NodeInfo{Hysteria2: &panel.Hysteria2Node{UpMbps: 10000, DownMbps: 20000}}
	bw, err := n.getBandwidthConfig(info)
	if err != nil || bw.MaxTx != 1250000000 || bw.MaxRx != 2500000000 {
		t.Fatalf("invalid throughput limits: %+v, %v", bw, err)
	}
	info.Hysteria2.DownMbps = -1
	if _, err := n.getBandwidthConfig(info); err == nil {
		t.Fatal("accepted negative rate")
	}
}
