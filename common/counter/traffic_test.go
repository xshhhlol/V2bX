package counter

import (
	"io"
	"net"
	"sync"
	"testing"
)

func TestTakeAbove(t *testing.T) {
	var s TrafficStorage
	s.UpCounter.Add(12)
	s.DownCounter.Add(30)
	if _, _, ok := s.TakeAbove(42, true); ok {
		t.Fatal("must retain at threshold")
	}
	for _, reset := range []bool{false, true} {
		if u, d, ok := s.TakeAbove(41, reset); !ok || u != 12 || d != 30 {
			t.Fatalf("got %d/%d, report %t", u, d, ok)
		}
	}
	if _, _, ok := s.TakeAbove(0, false); ok {
		t.Fatal("already reported")
	}
}

func TestTakeAboveConcurrent(t *testing.T) {
	var s TrafficStorage
	var writers sync.WaitGroup
	for range 8 {
		writers.Go(func() {
			for range 10000 {
				s.UpCounter.Add(1)
				s.DownCounter.Add(2)
			}
		})
	}
	var up, down int64
	for range 5000 {
		u, d, _ := s.TakeAbove(0, true)
		up += u
		down += d
	}
	writers.Wait()
	u, d, _ := s.TakeAbove(0, true)
	if up+u != 80000 || down+d != 160000 {
		t.Fatalf("lost increments, got %d/%d", up+u, down+d)
	}
}

// A connection using net.Conn directly shares totals with other connections
// for this user, even when its final read returns EOF.
func TestConnCounterAccumulates(t *testing.T) {
	var s TrafficStorage
	s.UpCounter.Add(123)
	s.DownCounter.Add(456)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		defer server.Close()
		_, _ = io.CopyN(server, server, 3)
	}()
	c := NewConnCounter(client, &s)
	if _, err := c.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if response, err := io.ReadAll(c); err != nil || string(response) != "abc" {
		t.Fatalf("got %q (%v)", response, err)
	}
	if up, down, _ := s.TakeAbove(0, true); up != 126 || down != 459 {
		t.Fatalf("got %d/%d bytes", up, down)
	}
}
