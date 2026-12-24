package hy2

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/core/v2/server"
	"go.uber.org/zap"
)

// Enabling a visit monitor causes the request hook to pre-read the HTTP
// header. The origin and panel should see identical bytes in either mode.
func TestHy2AuditTCPPrefixAccounting(t *testing.T) {
	h, traffic, p := trafficTestNode(t, 1)
	if err := h.ApplyUsers(p, nil); err != nil {
		t.Fatal(err)
	}
	n := &Hysteria2node{Tag: p.Tag, Logger: zap.NewNop()}
	hook, err := n.getRequestHook(&serverConfig{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := n.getOutboundConfig(&serverConfig{})
	if err != nil {
		t.Fatal(err)
	}
	certs := httptest.NewTLSServer(http.NotFoundHandler())
	certs.Close()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.NewServer(&server.Config{
		Conn: pc, TLSConfig: server.TLSConfig{Certificates: certs.TLS.Certificates},
		Authenticator: traffic, TrafficLogger: traffic,
		Outbound: out, RequestHook: hook, RequestScope: scopeRequest,
	})
	if err != nil {
		pc.Close()
		t.Fatal(err)
	}
	defer s.Close()
	go s.Serve()
	c, _, err := client.NewClient(&client.Config{ServerAddr: pc.LocalAddr(), Auth: p.Users[0].Uuid, TLSConfig: client.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	origin, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	l, err := limiter.GetLimiter(p.Tag)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"direct", "sniffed"} {
		t.Run(name, func(t *testing.T) {
			if name == "sniffed" {
				var visits limiter.VisitMonitor
				if err := visits.Update(&panel.VisitRules{Suffixes: []string{"normal.example"}}); err != nil {
					t.Fatal(err)
				}
				l.SetVisits(&visits)
			}
			addr := origin.Addr().String()
			if hook.Check(false, addr) != (name == "sniffed") {
				t.Fatal("wrong request hook mode")
			}
			stream, err := c.TCP(addr)
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			deadline := time.Now().Add(4 * time.Second)
			stream.SetDeadline(deadline)
			origin.SetDeadline(deadline)
			const first = "GET /index.html HTTP/1.1\r\nHost: normal.example\r\nConnection: close\r\n\r\n"
			if _, err := io.WriteString(stream, first); err != nil {
				t.Fatal(err)
			}
			dst, err := origin.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer dst.Close()
			dst.SetDeadline(deadline)
			for i, payload := range []string{first, "next-part"} {
				if i > 0 {
					if _, err := io.WriteString(stream, payload); err != nil {
						t.Fatal(err)
					}
				}
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(dst, got); err != nil || string(got) != payload {
					t.Fatalf("origin received %q, %v", got, err)
				}
				if _, err := io.WriteString(dst, "OK"); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(stream, make([]byte, 2)); err != nil {
					t.Fatal(err)
				}
				totals, err := h.GetUserTrafficSlice(p.Tag, true)
				want := panel.UserTraffic{UID: p.Users[0].Id, Upload: int64(len(payload)), Download: 2}
				if err != nil || len(totals) != 1 || totals[0] != want {
					t.Fatalf("got %+v err=%v want %+v", totals, err, want)
				}
			}
		})
	}
}
