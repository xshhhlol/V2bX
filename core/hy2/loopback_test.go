package hy2

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/core/v2/server"
	"go.uber.org/zap"
)

// BenchmarkHy2Loopback300 measures established TCP streams over independent
// QUIC connections. Each iteration downloads 256 KiB per client from a local
// origin. Run with -benchtime=3x to keep the offered load identical.
func BenchmarkHy2Loopback300(b *testing.B) {
	const active, download = 300, 256 << 10
	payload := bytes.Repeat([]byte("0123456789abcdef"), download/16)
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer origin.Close()
	go func() {
		for {
			conn, err := origin.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var trigger [1]byte
				for {
					if _, err := io.ReadFull(conn, trigger[:]); err != nil {
						return
					}
					if _, err := conn.Write(payload); err != nil {
						return
					}
				}
			}()
		}
	}()

	h, traffic, p := trafficTestNode(b, 5000)
	if _, err := h.AddUsers(p); err != nil {
		b.Fatal(err)
	}
	n := &Hysteria2node{Tag: p.Tag, Logger: zap.NewNop()}
	hook, err := n.getRequestHook(&serverConfig{})
	if err != nil {
		b.Fatal(err)
	}
	out, err := n.getOutboundConfig(&serverConfig{})
	if err != nil {
		b.Fatal(err)
	}
	certs := httptest.NewTLSServer(http.NotFoundHandler())
	certs.Close()
	sock, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	s, err := server.NewServer(&server.Config{
		Conn: sock, TLSConfig: server.TLSConfig{Certificates: certs.TLS.Certificates},
		Authenticator: traffic, EventLogger: &serverLogger{Tag: p.Tag, logger: n.Logger, sessionAdmission: true}, TrafficLogger: traffic,
		Outbound: out, RequestHook: hook, RequestScope: scopeRequest,
	})
	if err != nil {
		sock.Close()
		b.Fatal(err)
	}
	defer s.Close()
	go s.Serve()
	// Set up sessions before timing the steady-state transfer.
	conns := make([]net.Conn, active)
	buffers := make([][]byte, active)
	for i := range conns {
		c, _, err := client.NewClient(&client.Config{ServerAddr: sock.LocalAddr(), Auth: p.Users[i].Uuid, TLSConfig: client.TLSConfig{InsecureSkipVerify: true}})
		if err != nil {
			b.Fatal(err)
		}
		defer c.Close()
		conns[i], err = c.TCP(origin.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		defer conns[i].Close()
		buffers[i] = make([]byte, download)
	}
	b.SetBytes(active * download)
	trigger := []byte{1}
	for b.Loop() {
		var wg sync.WaitGroup
		for i, conn := range conns {
			wg.Go(func() {
				conn.SetDeadline(time.Now().Add(30 * time.Second))
				if _, err := conn.Write(trigger); err != nil {
					b.Error(err)
					return
				}
				if _, err := io.ReadFull(conn, buffers[i]); err != nil {
					b.Error(err)
					return
				}
				if !bytes.Equal(buffers[i], payload) {
					b.Error("unexpected download data")
				}
			})
		}
		wg.Wait()
		if b.Failed() {
			b.FailNow()
		}
	}
	totals, err := h.GetUserTrafficSlice(p.Tag, true)
	if err != nil || len(totals) != active {
		b.Fatalf("reported %d users, want %d: %v", len(totals), active, err)
	}
	for _, u := range totals {
		if u.Upload != int64(b.N) || u.Download != int64(b.N)*download {
			b.Fatalf("unexpected traffic for %d rounds: %+v", b.N, u)
		}
	}
}
