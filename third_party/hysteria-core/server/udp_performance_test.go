package server

import (
	"bytes"
	"fmt"
	"io"
	"runtime"
	"testing"
	"weak"

	"github.com/apernet/quic-go"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

// Serialize into the caller's buffer without involving a QUIC connection.
type udpTestSender struct {
	udpIO
	send func(*protocol.UDPMessage) error
}

func (s *udpTestSender) SendMessage(buf []byte, msg *protocol.UDPMessage) error {
	if msg.Serialize(buf) < 0 {
		return io.ErrShortBuffer
	}
	if s.send != nil {
		return s.send(msg)
	}
	return nil
}

func udpTestMessage(id uint32) *protocol.UDPMessage {
	return &protocol.UDPMessage{SessionID: id, FragCount: 1, Addr: "127.0.0.1:12345", Data: make([]byte, 1152)}
}

func TestUDPSendAutoFragAllocations(t *testing.T) {
	s, buf, msg := &udpTestSender{}, make([]byte, protocol.MaxUDPSize), udpTestMessage(1)
	allocs := testing.AllocsPerRun(1000, func() {
		if err := sendMessageAutoFrag(s, buf, msg); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("unfragmented send: got %.2f allocations, want 0", allocs)
	}
}

func BenchmarkUDPSendAutoFrag(b *testing.B) {
	s, buf, msg := &udpTestSender{}, make([]byte, protocol.MaxUDPSize), udpTestMessage(1)
	b.ReportAllocs()
	for b.Loop() {
		if err := sendMessageAutoFrag(s, buf, msg); err != nil {
			b.Fatal(err)
		}
	}
}

func TestUDPSendAutoFragErrors(t *testing.T) {
	buf, msg := make([]byte, protocol.MaxUDPSize), udpTestMessage(1)
	s := &udpTestSender{send: func(*protocol.UDPMessage) error { return io.ErrClosedPipe }}
	if err := sendMessageAutoFrag(s, buf, msg); err != io.ErrClosedPipe {
		t.Fatalf("ordinary error changed to %v", err)
	}

	msg.Data = bytes.Repeat([]byte("abc"), 1000)
	var joined []byte
	var next uint8
	s.send = func(m *protocol.UDPMessage) error {
		if m.FragCount == 1 {
			return fmt.Errorf("wrapped: %w", &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200})
		}
		if m.FragCount != 3 || m.FragID != next || m.PacketID == 0 || m.PacketID != msg.PacketID ||
			m.SessionID != msg.SessionID || m.Addr != msg.Addr || m.Size() > 1200 {
			t.Fatalf("unexpected fragment %d of %d (packet %d)", m.FragID, m.FragCount, m.PacketID)
		}
		next++
		joined = append(joined, m.Data...)
		return nil
	}
	if err := sendMessageAutoFrag(s, buf, msg); err != nil {
		t.Fatal(err)
	}
	if next != 3 || !bytes.Equal(joined, msg.Data) {
		t.Fatal("fragmented payload did not round-trip")
	}
}

type udpDiscardIO struct{ udpIO }

func (udpDiscardIO) Hook([][]byte, *string) (bool, error) { return true, nil }
func (udpDiscardIO) UDP(string) (UDPConn, error)          { return &udpDiscardConn{make(chan struct{})}, nil }

type udpDiscardConn struct{ done chan struct{} }

func (c *udpDiscardConn) ReadFrom([]byte) (int, string, error) {
	<-c.done
	return 0, "", io.EOF
}
func (*udpDiscardConn) WriteTo(b []byte, _ string) (int, error) { return len(b), nil }
func (c *udpDiscardConn) Close() error                          { close(c.done); return nil }

type udpDiscardLogger struct{}

func (udpDiscardLogger) New(uint32, string)  {}
func (udpDiscardLogger) Close(uint32, error) {}

func TestUDPSessionReleasesFirstPayload(t *testing.T) {
	m := newUDPSessionManager(udpDiscardIO{}, udpDiscardLogger{}, 0)
	defer m.cleanup(false)
	// Observe the backing arrays while the sessions and callbacks are still live.
	var refs [128]weak.Pointer[byte]
	for i := range refs {
		msg := udpTestMessage(uint32(i + 1))
		refs[i] = weak.Make(&msg.Data[0])
		m.feed(msg)
	}
	runtime.GC()
	runtime.GC()
	retained := 0
	for _, ref := range refs {
		if ref.Value() != nil {
			retained++
		}
	}
	if m.Count() != len(refs) || retained != 0 {
		t.Fatalf("%d active sessions, %d/%d first payloads retained", m.Count(), retained, len(refs))
	}
}

func TestUDPSessionReleasesReassembledFragments(t *testing.T) {
	m := newUDPSessionManager(udpDiscardIO{}, udpDiscardLogger{}, 0)
	defer m.cleanup(false)
	var refs []weak.Pointer[byte]
	for id := uint32(1); id <= 512; id++ {
		for part := range uint8(4) {
			msg := udpTestMessage(id)
			msg.PacketID, msg.FragCount, msg.FragID = 42, 4, part
			msg.Data = make([]byte, 1024)
			refs = append(refs, weak.Make(&msg.Data[0]))
			m.feed(msg)
			if part == 3 {
				if len(msg.Data) != 4096 {
					t.Fatalf("assembled %d bytes", len(msg.Data))
				}
				refs = append(refs, weak.Make(&msg.Data[0]))
			}
		}
		for range 3 {
			m.feed(udpTestMessage(id))
		}
	}
	runtime.GC()
	runtime.GC()
	for _, ref := range refs {
		if ref.Value() != nil {
			t.Fatal("completed fragment or assembled payload still retained")
		}
	}
	if m.Count() != 512 {
		t.Fatalf("only %d sessions remain", m.Count())
	}
}

func TestUDPSessionPreservesFragmentSuppression(t *testing.T) {
	entry := newUDPSessionEntry(1, udpDiscardIO{}, func(string) (UDPConn, error) { return &udpDiscardConn{make(chan struct{})}, nil }, func(error) {})
	defer entry.CloseWithErr(nil)
	feed := func(id uint16, index, count uint8, want int) {
		t.Helper()
		msg := udpTestMessage(1)
		msg.PacketID, msg.FragID, msg.FragCount = id, index, count
		if n, err := entry.Feed(msg); err != nil || n != want*1152 {
			t.Fatalf("packet %d fragment %d/%d: wrote %d, err=%v", id, index, count, n, err)
		}
	}
	feed(0, 1, 2, 0)
	feed(0, 1, 2, 0)
	feed(0, 0, 2, 2)
	feed(4, 0, 1, 1)
	feed(3, 2, 2, 0) // malformed packet cannot reset duplicate suppression
	feed(0, 0, 2, 0)
	feed(0, 1, 2, 0)
	feed(0, 0, 3, 0) // a new fragment count starts a fresh packet
	feed(0, 1, 3, 0)
	feed(0, 2, 3, 3)
	feed(1, 0, 2, 0)
	feed(1, 1, 2, 2)
	feed(0, 0, 2, 0)
	feed(0, 1, 2, 2)
}
