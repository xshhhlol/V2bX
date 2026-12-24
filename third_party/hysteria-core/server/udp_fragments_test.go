package server

import (
	"bytes"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

func fragmentForTest(id uint16, index uint8, addr, data string) *protocol.UDPMessage {
	return &protocol.UDPMessage{SessionID: 1, PacketID: id, FragID: index, FragCount: 2, Addr: addr, Data: []byte(data)}
}

func TestUDPSessionInterleavedFragments(t *testing.T) {
	e := newUDPSessionEntry(1, udpDiscardIO{}, func(string) (UDPConn, error) { return &udpDiscardConn{make(chan struct{})}, nil }, func(error) {})
	defer e.CloseWithErr(nil)
	const addr = "127.0.0.1:8080"
	want := []int{0, 0, 0, 2048, 2048, 0, 0}
	for i, seq := range []int{0, 2, 0, 1, 3, 0, 1} {
		// A0, B0, duplicate A0, A1, B1, duplicate A0 and A1.
		msg := fragmentForTest(uint16(seq/2), uint8(seq%2), addr, "")
		msg.Data = bytes.Repeat([]byte{byte(seq)}, 1024)
		n, err := e.Feed(msg)
		if err != nil || n != want[i] {
			t.Fatalf("step %d forwarded %d bytes, err=%v", i, n, err)
		}
		if n != 0 {
			expected := append(bytes.Repeat([]byte{byte(seq - 1)}, 1024), bytes.Repeat([]byte{byte(seq)}, 1024)...)
			if !bytes.Equal(msg.Data, expected) {
				t.Fatalf("mixed or reordered payloads at step %d", i)
			}
		}
	}
	if e.fragments.bytes != 0 {
		t.Fatalf("retained %d bytes", e.fragments.bytes)
	}
}

func TestUDPFragmentTargetsAndIDReuse(t *testing.T) {
	e := &udpSessionEntry{}
	now := time.Now()
	const a, b = "example.com:443", "example.com:8443"
	feed := func(addr string, index uint8, data, want string) {
		t.Helper()
		got := e.reassemble(fragmentForTest(17, index, addr, data), now)
		if want == "" {
			if got != nil {
				t.Fatal("premature or duplicate delivery")
			}
			return
		}
		if got == nil || got.Addr != addr || string(got.Data) != want || got.FragCount != 1 || got.FragID != 0 {
			t.Fatalf("reassembly for %s: %+v", addr, got)
		}
	}
	feed(a, 1, "b", "")
	feed(b, 0, "x", "")
	feed(a, 0, "a", "ab")
	feed(b, 1, "y", "xy")
	now = now.Add(fragmentDuplicateWindow - time.Nanosecond)
	feed(a, 0, "a", "")
	now = now.Add(time.Nanosecond)
	feed(a, 0, "c", "")
	feed(a, 1, "d", "cd")
}

func TestUDPFragmentExpiryDuringOrdinaryTraffic(t *testing.T) {
	m := newUDPSessionManager(udpDiscardIO{}, udpDiscardLogger{}, time.Minute)
	defer m.cleanup(false)
	m.feed(udpTestMessage(1))
	e := m.m[1]
	if e.fragments != nil {
		t.Fatal("ordinary packet allocated a fragment window")
	}
	const addr = "127.0.0.1:12345"
	start := time.Now().Add(-fragmentLifetime)
	e.reassemble(fragmentForTest(1, 0, addr, "stale"), start)
	e.reassemble(fragmentForTest(1, 0, addr, "stale"), start.Add(fragmentLifetime/2))
	m.feed(udpTestMessage(1))
	m.cleanup(true)
	if m.Count() != 1 || e.fragments != nil {
		t.Fatal("partial packet survived expiry or live association was closed")
	}
	if got := e.reassemble(fragmentForTest(1, 1, addr, "last"), time.Now()); got != nil {
		t.Fatal("expired and fresh fragments were combined")
	}
	e.CloseWithErr(nil)
	if e.fragments != nil {
		t.Fatal("window survived Close")
	}
}

func TestUDPFragmentBounds(t *testing.T) {
	e := &udpSessionEntry{}
	now := time.Now()
	for i := range maxFragmentGroups + 1 {
		e.reassemble(fragmentForTest(uint16(i), 0, "a:1", "a"), now.Add(time.Duration(i)))
	}
	now = now.Add(time.Millisecond)
	if got := e.reassemble(fragmentForTest(1, 1, "a:1", "b"), now); got == nil || string(got.Data) != "ab" {
		t.Fatalf("wrong group evicted: %+v", got)
	}
	if got := e.reassemble(fragmentForTest(0, 1, "a:1", "b"), now); got != nil {
		t.Fatal("oldest group was not evicted")
	}

	e = &udpSessionEntry{}
	for i := range uint8(255) {
		msg := fragmentForTest(1, i, "a:1", "")
		msg.FragCount = 255
		msg.Data = make([]byte, 1100)
		if e.reassemble(msg, now) != nil || e.fragments.bytes > maxFragmentBytes {
			t.Fatal("exceeded fragment budget")
		}
		if e.fragments.bytes == 0 {
			return
		}
	}
	t.Fatal("no packet discarded at the byte limit")
}
