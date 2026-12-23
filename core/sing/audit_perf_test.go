package sing

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/canceler"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type auditBenchmarkPacket struct {
	N.PacketConn
	target M.Socksaddr
}

type idlePacketSource struct {
	N.PacketConn
	ready *sync.WaitGroup
	stop  <-chan struct{}
}

func (s *idlePacketSource) SetReadDeadline(time.Time) error { return nil }
func (s *idlePacketSource) InitializeReadWaiter(o N.ReadWaitOptions) bool {
	return o.NeedHeadroom()
}

func (s *idlePacketSource) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	s.ready.Done()
	<-s.stop
	return nil, M.Socksaddr{}, io.EOF
}

func (s *idlePacketSource) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	s.ready.Done()
	<-s.stop
	runtime.KeepAlive(b)
	return M.Socksaddr{}, io.EOF
}

// TestAuditIdleHeap isolates the copy loop, excluding transport and socket
// buffers. Run individually so unrelated allocations do not skew HeapAlloc.
func TestAuditIdleHeap(t *testing.T) {
	if os.Getenv("V2BX_SCALE_TEST") != "1" {
		t.Skip("set V2BX_SCALE_TEST=1 to measure the idle UDP heap")
	}
	sample := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	const count = 1000
	stop := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(count)
	l := &limiter.Limiter{}
	d := M.ParseSocksaddr("192.0.2.1:443")
	before := sample()
	for range count {
		raw := &idlePacketSource{ready: &ready, stop: stop}
		_, src := canceler.NewPacketConn(context.Background(), raw, 5*time.Minute)
		src = bufio.NewCachedPacketConn(src, buf.As([]byte("prefill")), d)
		a := &auditPacketConn{PacketConn: src, limiter: l}
		dst := a.AuditPacketWriter(&auditBenchmarkPacket{}, d.Addr, false)
		src = counter.NewPacketConnCounter(a, &counter.TrafficStorage{})
		done.Go(func() { _, _ = bufio.CopyPacket(dst, src) })
	}
	ready.Wait()
	used := sample() - before
	close(stop)
	done.Wait()
	t.Logf("%d waiting UDP associations, heap delta %.2f MiB", count, float64(used)/(1<<20))
}

func (p *auditBenchmarkPacket) ReadPacket(*buf.Buffer) (M.Socksaddr, error) { return p.target, nil }
func (p *auditBenchmarkPacket) WritePacket(*buf.Buffer, M.Socksaddr) error  { return nil }

// Round-robin active associations, measuring the audit and accounting layers
// with a prefilled datagram, independent of socket, transport and cipher costs.
func BenchmarkAuditUDP(b *testing.B) {
	const tag = "audit-benchmark"
	users := make([]panel.UserInfo, 5000)
	for i := range users {
		users[i] = panel.UserInfo{Id: i + 1, Uuid: fmt.Sprintf("c0ffee00-0000-4000-8000-%012d", i+1)}
	}
	limiter.Init()
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, users, nil)
	defer limiter.DeleteLimiter(tag)
	for _, tc := range []struct {
		name   string
		rules  panel.Rules
		domain string
	}{
		{"empty", panel.Rules{}, ""},
		{"domain", panel.Rules{Regexp: []string{"blocked.example"}}, ""},
		{"sniffed", panel.Rules{Regexp: []string{"blocked.example"}}, "media.example"},
		{"protocol", panel.Rules{Protocol: []string{"bittorrent"}}, ""},
	} {
		b.Run(tc.name, func(b *testing.B) {
			if err := l.UpdateRule(&tc.rules); err != nil {
				b.Fatal(err)
			}
			var h HookServer
			var conns [300]struct{ reader, writer N.PacketConn }
			for i := range conns {
				p := &auditBenchmarkPacket{target: M.ParseSocksaddr("192.0.2.1:443")}
				m := adapter.InboundContext{Inbound: tag, User: users[i].Uuid, Destination: p.target, Domain: tc.domain, Source: M.ParseSocksaddr("192.0.2.2:50001")}
				conns[i].reader = h.RoutedPacketConnection(context.Background(), p, m, nil, nil)
				a := common.MustCast[*auditPacketConn](conns[i].reader)
				conns[i].writer = a.AuditPacketWriter(p, p.target.Addr, false)
			}
			data := make([]byte, 1200)
			for i := range data {
				data[i] = byte(0x51 + i*7)
			}
			packet := buf.As(data)
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				c := &conns[i]
				d, err := c.reader.ReadPacket(packet)
				if err != nil {
					b.Fatal(err)
				}
				if err := c.writer.WritePacket(packet, d); err != nil {
					b.Fatal(err)
				}
				i = (i + 1) % len(conns)
			}
		})
	}
}
