package tuic

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func TestServerUDPAssociationReuse(t *testing.T) {
	s := &serverSession[int]{ctx: context.Background(), connDone: make(chan struct{}), udpConnMap: make(map[uint16]*udpPacketConn)}
	const id = 7
	start := make(chan struct{})
	var created atomic.Int32
	var first atomic.Pointer[udpPacketConn]
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			<-start
			c, fresh := s.udpAssociation(id, true)
			if fresh {
				created.Add(1)
			}
			first.CompareAndSwap(nil, c)
			if c == nil || c != first.Load() {
				t.Error("concurrent streams used different associations")
			}
		})
	}
	close(start)
	wg.Wait()
	if created.Load() != 1 {
		t.Fatalf("created %d handlers", created.Load())
	}
	old := first.Load()
	s.dissociateUDP(id)
	if old.ctx.Err() == nil {
		t.Fatal("dissociated connection still alive")
	}
	current, fresh := s.udpAssociation(id, false)
	if !fresh || current == old || current.udpStream {
		t.Fatal("failed to reuse association ID")
	}
	old.Close()
	if c, fresh := s.udpAssociation(id, false); fresh || c != current {
		t.Fatal("late close removed the replacement")
	}
	current.Close()
	close(s.connDone)
	if c, _ := s.udpAssociation(id, true); c != nil {
		t.Fatal("created association after shutdown")
	}
}

func BenchmarkServerUDPAssociation(b *testing.B) {
	s := &serverSession[int]{ctx: context.Background(), connDone: make(chan struct{}), udpConnMap: make(map[uint16]*udpPacketConn)}
	c, _ := s.udpAssociation(7, false)
	defer c.Close()
	b.ReportAllocs()
	for b.Loop() {
		if got, created := s.udpAssociation(7, false); created || got != c {
			b.Fatal("lost live association")
		}
	}
}

// Encode with the unmodified TUIC writer and compare to the original decoder.
func TestServerDatagramCompatibility(t *testing.T) {
	for _, addr := range []M.Socksaddr{
		M.ParseSocksaddr("192.0.2.1:53"),
		M.ParseSocksaddr("[2001:db8::2]:1234"),
		M.ParseSocksaddr("[::ffff:192.0.2.1]:65535"),
		M.ParseSocksaddr("test.example:443"),
		{},
	} {
		for _, size := range []int{0, 17, 1200} {
			original := &udpMessage{sessionID: 0x7123, packetID: 0x1234, fragmentTotal: 3, fragmentID: 2, destination: addr, data: buf.As(bytes.Repeat([]byte{0xab}, size))}
			packed := original.pack()
			wire := packed.Bytes()[2:]
			for n := 0; n <= len(wire); n++ {
				var got, want udpMessage
				err := decodeServerDatagram(&got, wire[:n])
				refErr := decodeUDPMessage(&want, wire[:n])
				if (err == nil) != (refErr == nil) {
					t.Fatalf("length %d/%d %v: %v vs %v", n, len(wire), addr, err, refErr)
				}
				if err == nil && (got.sessionID != want.sessionID || got.packetID != want.packetID || got.fragmentTotal != want.fragmentTotal || got.fragmentID != want.fragmentID || got.destination != want.destination || !bytes.Equal(got.data.Bytes(), want.data.Bytes())) {
					t.Fatalf("different decoded fields for %v size %d", addr, size)
				}
			}
			if decodeServerDatagram(new(udpMessage), append(bytes.Clone(wire), 1)) == nil {
				t.Fatal("accepted trailing bytes")
			}
			packed.Release()
		}
	}
}

func BenchmarkServerDatagram(b *testing.B) {
	m := &udpMessage{fragmentTotal: 1, destination: M.ParseSocksaddr("192.0.2.1:53"), data: buf.As(make([]byte, 1024))}
	packed := m.pack()
	defer packed.Release()
	for _, tc := range []struct {
		name   string
		decode func(*udpMessage, []byte) error
	}{{"reference", decodeUDPMessage}, {"server", decodeServerDatagram}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			var parsed udpMessage
			for b.Loop() {
				if err := tc.decode(&parsed, packed.Bytes()[2:]); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
