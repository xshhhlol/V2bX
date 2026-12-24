package tuic

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// This is sing-quic 4e091c6's original sender, still used by the client.
// Simulate only the synchronous frame sink to compare wire bytes and allocations.
func referenceServerWrite(payload *buf.Buffer, dst M.Socksaddr, mtu int, send func([]byte) error) error {
	message := allocMessage()
	*message = udpMessage{sessionID: 0x1234, packetID: 0x5678, fragmentTotal: 1, destination: dst, data: payload}
	defer message.releaseMessage()
	if mtu > message.headerSize() && payload.Len() > mtu-message.headerSize() {
		fragments := fragUDPMessage(message, mtu)
		defer releaseMessages(fragments)
		for _, fragment := range fragments {
			packet := fragment.pack()
			err := send(packet.Bytes())
			packet.Release()
			if err != nil {
				return err
			}
		}
		return nil
	}
	packet := message.pack()
	defer packet.Release()
	return send(packet.Bytes())
}

func captureServerFrames(frames *[][]byte) func([]byte) error {
	return func(frame []byte) error {
		*frames = append(*frames, bytes.Clone(frame))
		return nil
	}
}

func TestServerPacketWire(t *testing.T) {
	// Independent TUIC v5 vectors: big-endian command and IDs, size excluding
	// the address, and no port on ATYP_NONE (Mihomo v1.19.35, v5/protocol.go).
	for _, tc := range []struct {
		dst  M.Socksaddr
		wire string
	}{
		{M.ParseSocksaddr("192.0.2.1:53"), "0502123456780100000201c00002010035abcd"},
		{M.ParseSocksaddr("[2001:db8::1]:443"), "050212345678010000020220010db800000000000000000000000101bbabcd"},
		{M.ParseSocksaddr("test.example:443"), "05021234567801000002000c746573742e6578616d706c6501bbabcd"},
		{M.Socksaddr{}, "05021234567801000002ffabcd"},
	} {
		var frames [][]byte
		err := sendServerFragments(0x1234, 0x5678, []byte{0xab, 0xcd}, tc.dst, 1197, captureServerFrames(&frames))
		if err != nil || len(frames) != 1 || hex.EncodeToString(frames[0]) != tc.wire {
			t.Fatalf("address %v: %x, %v", tc.dst, frames, err)
		}
	}
}

func TestServerPacketFragments(t *testing.T) {
	dst := M.ParseSocksaddr("192.0.2.1:53")
	var frames [][]byte
	payload := []byte{0xab, 0xcd, 0xef}
	if err := sendServerFragments(0x1234, 0x5678, payload, dst, 19, captureServerFrames(&frames)); err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 || hex.EncodeToString(frames[0]) != "0502123456780200000201c00002010035abcd" ||
		hex.EncodeToString(frames[1]) != "05021234567802010001ffef" {
		t.Fatalf("unexpected fragments: %x", frames)
	}
	c := newUDPPacketConn(t.Context(), nil, false, true, func() {})
	defer c.Close()
	for range 2 { // Reuse the same packet ID immediately after reassembly.
		for _, i := range []int{1, 1, 0} {
			m := allocMessage()
			if err := decodeServerDatagram(m, frames[i][2:]); err != nil {
				t.Fatal(err)
			}
			c.inputPacket(m)
		}
		if len(c.data) != 1 {
			t.Fatalf("got %d assembled packets", len(c.data))
		}
		b, address, err := c.WaitReadPacket()
		if err != nil || address != dst || !bytes.Equal(b.Bytes(), payload) {
			t.Fatalf("bad reassembly: %v, %v", address, err)
		}
		b.Release()
		c.defragger.packetMap.Range(func(id uint16, _ *packetItem) {
			t.Errorf("retained completed packet %d", id)
		})
	}
}

func TestServerPacketCompatibility(t *testing.T) {
	for _, dst := range []M.Socksaddr{
		M.ParseSocksaddr("192.0.2.1:53"), M.ParseSocksaddr("[2001:db8::1]:443"),
		M.ParseSocksaddr("[::ffff:192.0.2.1]:65535"), M.ParseSocksaddr("test.example:443"),
		{Fqdn: strings.Repeat("x", 255), Port: 65535}, {},
	} {
		for _, stream := range []bool{false, true} {
			c := newUDPPacketConn(t.Context(), nil, stream, true, func() {})
			c.sessionID = 0x1234
			mtu := 1197
			if stream {
				mtu = 0
			}
			stride := 1197 - 10 - AddressSerializer.AddrPortLen(dst)
			for _, size := range []int{0, 1, stride - 1, stride, stride + 1, 2 * stride, 65535} {
				payload := make([]byte, size)
				for i := range payload {
					payload[i] = byte(i)
				}
				original := bytes.Clone(payload)
				var want, got [][]byte
				if err := referenceServerWrite(buf.As(payload), dst, mtu, captureServerFrames(&want)); err != nil {
					t.Fatal(err)
				}
				err := c.writeServerPacket(0x5678, payload, dst, captureServerFrames(&got))
				if err != nil || !slices.EqualFunc(got, want, bytes.Equal) || !bytes.Equal(original, payload) {
					t.Fatalf("size %d address %v stream %v: frames %d want %d, error %v", size, dst, stream, len(got), len(want), err)
				}
			}
			c.Close()
		}
	}
}

func TestServerPacketRetry(t *testing.T) {
	c := newUDPPacketConn(t.Context(), nil, false, true, func() {})
	defer c.Close()
	c.sessionID = 0x1234
	dst := M.ParseSocksaddr("192.0.2.1:53")
	payload := bytes.Repeat([]byte("data"), 270)
	var got, want [][]byte
	if err := referenceServerWrite(buf.As(payload), dst, 697, captureServerFrames(&want)); err != nil {
		t.Fatal(err)
	}
	first := true
	err := c.writeServerPacket(0x5678, payload, dst, func(frame []byte) error {
		if first {
			first = false
			return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 700}
		}
		return captureServerFrames(&got)(frame)
	})
	if err != nil || c.serverMTU.Load() != 697 || !slices.EqualFunc(got, want, bytes.Equal) {
		t.Fatalf("MTU retry: %d packets with MTU %d, error %v", len(got), c.serverMTU.Load(), err)
	}
	calls := 0
	stop := errors.New("test stop")
	err = c.writeServerPacket(0x5678, payload, dst, func([]byte) error { calls++; return stop })
	if !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("unexpected retry: calls %d, error %v", calls, err)
	}
	// Never wrap the protocol's one-byte fragment count.
	c.serverMTU.Store(18)
	err = c.writeServerPacket(0x5678, payload, dst, func([]byte) error { t.Fatal("unexpected frame"); return nil })
	if err == nil {
		t.Fatal("accepted too many fragments")
	}
}

func serverTestInput(id uint16, fragments uint8) *udpMessage {
	m := allocMessage()
	m.packetID, m.fragmentTotal = id, fragments
	m.data = buf.NewSize(32)
	m.data.Extend(32)
	return m
}

func TestServerPacketCleanup(t *testing.T) {
	c := newUDPPacketConn(t.Context(), nil, false, true, func() {})
	var owned []*buf.Buffer
	for i := range cap(c.data) + 1 {
		m := serverTestInput(uint16(i), 1)
		owned = append(owned, m.data)
		c.inputPacket(m)
	}
	if c.defragger != nil || len(c.data) != cap(c.data) || owned[len(owned)-1].Len() != 0 {
		t.Fatal("unfragmented input allocated a cache or leaked the dropped message")
	}
	for i := range 12 {
		m := serverTestInput(uint16(i), 2)
		owned = append(owned, m.data)
		c.inputPacket(m)
	}
	if c.defragger == nil {
		t.Fatal("missing reassembly cache")
	}
	c.closeWithError(net.ErrClosed)
	if len(c.data) != 0 || c.defragger != nil {
		t.Fatal("pending packets after dissociation")
	}
	for _, fragments := range []uint8{1, 2} {
		m := serverTestInput(7, fragments)
		owned = append(owned, m.data)
		c.inputPacket(m)
	}
	if len(c.data) != 0 || c.defragger != nil {
		t.Fatal("accepted input after dissociation")
	}
	for _, b := range owned {
		if b.Len() != 0 {
			t.Fatal("unreleased packet data")
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	b := buf.NewSize(32)
	b.Extend(32)
	dst := M.ParseSocksaddr("192.0.2.1:53")
	if !errors.Is(c.WritePacket(b, dst), net.ErrClosed) || b.Len() != 0 {
		t.Fatal("failed write retained owned buffer")
	}
	p := []byte("borrowed")
	if _, err := c.WriteTo(p, dst); !errors.Is(err, net.ErrClosed) || string(p) != "borrowed" {
		t.Fatal("failed write modified caller data")
	}
}

func TestServerPacketConcurrentClose(t *testing.T) {
	c := newUDPPacketConn(t.Context(), nil, true, true, func() {})
	var wg sync.WaitGroup
	for id := range 8 {
		wg.Go(func() {
			for i := range 128 {
				m := serverTestInput(uint16(id), 2)
				m.fragmentID = uint8(i % 2)
				c.inputPacket(m)
			}
		})
	}
	wg.Go(func() { c.closeWithError(net.ErrClosed) })
	wg.Go(func() { c.Close() })
	wg.Go(func() {
		for {
			b, _, err := c.WaitReadPacket()
			if err != nil {
				return
			}
			b.Release()
		}
	})
	wg.Wait()
	if len(c.data) != 0 || c.defragger != nil {
		t.Fatal("pending packets after concurrent close")
	}
}

func BenchmarkServerPacketAssociation(b *testing.B) {
	// The unchanged client path still constructs the defragger eagerly.
	for _, tc := range []struct {
		name   string
		server bool
	}{{"reference", false}, {"server", true}} {
		b.Run("new/"+tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				c := newUDPPacketConn(context.Background(), nil, false, tc.server, func() {})
				c.cancel(net.ErrClosed)
			}
		})
		b.Run("queue/"+tc.name, func(b *testing.B) {
			c := newUDPPacketConn(context.Background(), nil, false, tc.server, func() {})
			defer c.cancel(net.ErrClosed)
			m := &udpMessage{fragmentTotal: 1}
			b.ReportAllocs()
			for b.Loop() {
				c.inputPacket(m)
				<-c.data
			}
		})
	}
}

func BenchmarkServerPacketWrite(b *testing.B) {
	dst := M.ParseSocksaddr("192.0.2.1:53")
	send := func([]byte) error { return nil }
	for _, tc := range []struct {
		name string
		size int
	}{{"single", 1024}, {"fragmented", 4096}} {
		payload := buf.As(make([]byte, tc.size))
		b.Run(tc.name+"/reference", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := referenceServerWrite(payload, dst, 1197, send); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(tc.name+"/server", func(b *testing.B) {
			c := newUDPPacketConn(context.Background(), nil, false, true, func() {})
			defer c.Close()
			c.sessionID = 0x1234
			b.ReportAllocs()
			for b.Loop() {
				if err := c.writeServerPacket(0x5678, payload.Bytes(), dst, send); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
