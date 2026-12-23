package sing

import (
	"context"
	"io"
	"net/netip"
	"sync"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type auditWaitSource struct {
	auditTestPacketConn
	options N.ReadWaitOptions
	last    *buf.Buffer
}

func (s *auditWaitSource) InitializeReadWaiter(o N.ReadWaitOptions) bool {
	s.options = o
	return false
}

func (s *auditWaitSource) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	if len(s.destinations) == 0 {
		return nil, M.Socksaddr{}, io.ErrClosedPipe
	}
	s.last = s.options.NewPacketBuffer()
	d, err := s.ReadPacket(s.last)
	s.options.PostReturn(s.last)
	return s.last, d, err
}

func TestAuditPacketWaiter(t *testing.T) {
	a := M.ParseSocksaddr("192.0.2.1:443")
	b := M.ParseSocksaddr("192.0.2.2:8443")
	src := &auditWaitSource{}
	src.destinations = []M.Socksaddr{a, a}
	// Match the nested buffered packets installed by sing-box's route sniff.
	cached := bufio.NewCachedPacketConn(src, buf.As([]byte("second")), b)
	cached = bufio.NewCachedPacketConn(cached, buf.As([]byte("first")), a)
	l := &limiter.Limiter{}
	conn := &auditPacketConn{PacketConn: cached, limiter: l, metadata: adapter.InboundContext{Destination: a}, initialAddress: a.String()}
	w, ok := bufio.CreatePacketReadWaiter(conn)
	if !ok {
		t.Fatal("read waiter hidden by audit or sniff cache")
	}
	options := N.ReadWaitOptions{FrontHeadroom: 8, RearHeadroom: 16}
	if w.InitializeReadWaiter(options) || src.options != options {
		t.Fatal("read options changed")
	}
	for _, want := range []struct {
		data   string
		target M.Socksaddr
	}{{"first", a}, {"second", b}, {"test-packet", a}} {
		p, d, err := w.WaitReadPacket()
		if err != nil {
			t.Fatal(err)
		}
		if d != want.target || string(p.Bytes()) != want.data || p.Start() < 8 || p.FreeLen() < 16 {
			t.Fatalf("wrong packet, target or headroom: %v %q start=%d free=%d", d, p.Bytes(), p.Start(), p.FreeLen())
		}
		p.Release()
	}
	if err := l.UpdateRule(&panel.Rules{Regexp: []string{"192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	if p, _, err := w.WaitReadPacket(); err == nil || p != nil || !src.closed || src.last.Cap() != 0 {
		t.Fatal("hot rule did not reject, release and close the live packet")
	}
}

func TestAuditPacketWaiterCachedDeny(t *testing.T) {
	a := M.ParseSocksaddr("192.0.2.1:443")
	b := M.ParseSocksaddr("192.0.2.2:8443")
	l := &limiter.Limiter{}
	if err := l.UpdateRule(&panel.Rules{Regexp: []string{"192.0.2.2"}}); err != nil {
		t.Fatal(err)
	}
	src := &auditWaitSource{}
	first, second := buf.NewPacket(), buf.NewPacket()
	cached := bufio.NewCachedPacketConn(src, second, a)
	cached = bufio.NewCachedPacketConn(cached, first, b)
	conn := &auditPacketConn{PacketConn: cached, limiter: l, metadata: adapter.InboundContext{Destination: a}, initialAddress: a.String()}
	w, ok := bufio.CreatePacketReadWaiter(conn)
	if !ok {
		t.Fatal("missing waiter")
	}
	w.InitializeReadWaiter(N.ReadWaitOptions{})
	if p, _, err := w.WaitReadPacket(); err == nil || p != nil || !src.closed || first.Cap() != 0 || second.Cap() != 0 {
		t.Fatal("cached forbidden target was allowed or buffers retained")
	}
}

func TestAuditPacketWaiterFallback(t *testing.T) {
	conn := &auditPacketConn{PacketConn: &auditTestPacketConn{}, limiter: &limiter.Limiter{}}
	if _, ok := bufio.CreatePacketReadWaiter(conn); ok {
		t.Fatal("ordinary reader should retain ReadPacket fallback")
	}
	conn.PacketConn = &auditWaitSource{}
	w, ok := bufio.CreatePacketReadWaiter(conn)
	if !ok {
		t.Fatal("missing waiter")
	}
	w.InitializeReadWaiter(N.ReadWaitOptions{})
	if p, _, err := w.WaitReadPacket(); p != nil || err != io.ErrClosedPipe {
		t.Fatalf("read error lost: %v", err)
	}
}

type auditTestResolver struct {
	adapter.DNSRouter
	m *adapter.InboundContext
}

func (r *auditTestResolver) Lookup(ctx context.Context, host string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.m = adapter.ContextFrom(ctx)
	return []netip.Addr{netip.MustParseAddr("192.0.2.2")}, nil
}

type auditTestSink struct {
	N.PacketConn
	written M.Socksaddr
}

func (s *auditTestSink) WritePacket(b *buf.Buffer, d M.Socksaddr) error {
	defer b.Release()
	s.written = d
	return nil
}

func TestAuditPacketAlternateDomain(t *testing.T) {
	a := M.ParseSocksaddr("192.0.2.1:443")
	b := M.ParseSocksaddr("other.example:8443")
	l := &limiter.Limiter{}
	if err := l.UpdateRule(&panel.Rules{Regexp: []string{"192.0.2.3", "first.example"}, Protocol: []string{"bittorrent"}}); err != nil {
		t.Fatal(err)
	}
	dns := &auditTestResolver{}
	conn := &auditPacketConn{
		limiter: l, ctx: context.Background(), hook: &HookServer{dns: dns},
		metadata: adapter.InboundContext{Destination: a, Domain: "first.example", Protocol: "bittorrent", RouteOriginalDestination: a, DestinationAddresses: []netip.Addr{a.Addr}},
	}
	sink := &auditTestSink{}
	w := conn.AuditPacketWriter(sink, a.Addr, false)
	if err := w.WritePacket(buf.NewPacket(), b); err != nil {
		t.Fatal(err)
	}
	if sink.written != M.ParseSocksaddr("192.0.2.2:8443") || dns.m == nil || dns.m.RouteOriginalDestination != b || dns.m.Domain != "" || dns.m.Protocol != "" {
		t.Fatal("alternate target inherited the original destination or sniff results")
	}
	if err := w.WritePacket(buf.NewPacket(), a); err == nil {
		t.Fatal("initial target lost its sniff results")
	}
	if err := l.UpdateRule(&panel.Rules{Regexp: []string{"192.0.2.2"}}); err != nil {
		t.Fatal(err)
	}
	packet := buf.NewPacket()
	if err := w.WritePacket(packet, b); err == nil || packet.Cap() != 0 {
		t.Fatal("failed to enforce updated resolved IP block")
	}
}

func TestAuditConcurrentFirstCounter(t *testing.T) {
	var h HookServer
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 300 {
		wg.Go(func() {
			<-start
			h.trafficCounter("node").GetCounter("user").UpCounter.Add(1)
		})
	}
	close(start)
	wg.Wait()
	if n := h.trafficCounter("node").GetUpCount("user"); n != 300 {
		t.Fatalf("initial concurrent writes lost, got %d", n)
	}
}
