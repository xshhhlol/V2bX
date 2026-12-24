package tuic

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func fragmentSession(t *testing.T) *serverSession[int] {
	return &serverSession[int]{ctx: t.Context(), connDone: make(chan struct{}), udpConnMap: make(map[uint16]*udpPacketConn)}
}

// Exercise the existing client encoder, including ATYP_NONE on later pieces,
// and both server decoders. Routing must follow the first *delivered* packet.
func TestServerRouteFromCompletePacket(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, order := range [][2]int{{0, 1}, {1, 0}} {
			s := fragmentSession(t)
			dst := M.ParseSocksaddr("example.org:443")
			payload := bytes.Repeat([]byte{1, 2, 3, 4}, 512)
			fragments := fragUDPMessage(&udpMessage{sessionID: 7, packetID: 9, data: buf.As(payload), destination: dst}, 1197)
			if len(fragments) != 2 || fragments[1].destination.IsValid() {
				t.Fatal("expected two fragments with address on fragment 0 only")
			}
			var conn *udpPacketConn
			for step, i := range order {
				wire := fragments[i].pack()
				m := allocMessage()
				var err error
				if stream {
					err = readUDPMessage(m, bytes.NewReader(wire.Bytes()[2:]))
				} else {
					err = decodeServerDatagram(m, bytes.Clone(wire.Bytes()[2:]))
				}
				wire.Release()
				if err != nil {
					t.Fatal(err)
				}
				conn, _ = s.udpAssociation(m.sessionID, stream)
				address, start := conn.inputServerPacket(m)
				if start != (step == 1) || (start && address != dst) || len(conn.data) != step {
					t.Fatalf("stream=%t order=%v step=%d: address=%v start=%t", stream, order, step, address, start)
				}
			}
			b, dest, err := conn.WaitReadPacket()
			if err != nil || dest != dst || !bytes.Equal(b.Bytes(), payload) {
				t.Fatalf("incorrect first datagram: %v %v", dest, err)
			}
			b.Release()
			conn.Close()
		}
	}
}

func TestServerFirstCompleteWins(t *testing.T) {
	s := fragmentSession(t)
	conn, _ := s.udpAssociation(1, true)
	defer conn.Close()
	partial := serverTestInput(1, 2)
	partial.fragmentID = 1
	if _, start := conn.inputServerPacket(partial); start {
		t.Fatal("started with an addressless fragment")
	}
	// A later complete packet can select the destination, but cannot
	// override the return mode established by the earlier fragment.
	next, fresh := s.udpAssociation(1, false)
	if fresh || conn != next || !next.udpStream {
		t.Fatal("first transport was lost")
	}
	winners := make(chan M.Socksaddr, 32)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			m := serverTestInput(uint16(2+i), 1)
			m.destination = M.Socksaddr{Fqdn: "test.example", Port: uint16(10 + i)}
			if dst, start := conn.inputServerPacket(m); start {
				winners <- dst
			}
		})
	}
	wg.Wait()
	if len(winners) != 1 {
		t.Fatalf("got %d routing handlers", len(winners))
	}
	b, dst, err := conn.WaitReadPacket()
	if err != nil || dst != <-winners {
		t.Fatal("route disagreed with first queued packet")
	}
	b.Release()
	last := serverTestInput(1, 2)
	last.destination = M.ParseSocksaddr("192.0.2.11:1234")
	if _, start := conn.inputServerPacket(last); start || len(conn.data) != 32 {
		t.Fatal("late completion restarted routing or lost data")
	}
}

func TestServerFragmentExpiration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := fragmentSession(t)
		var input []*buf.Buffer
		var active []*udpPacketConn
		for i := range 32 {
			c, _ := s.udpAssociation(uint16(i), false)
			active = append(active, c)
			defer c.Close()
			m := serverTestInput(1, 2)
			input = append(input, m.data)
			c.inputServerPacket(m)
		}
		missing, _ := s.udpAssociation(100, true)
		missing.inputServerPacket(serverTestInput(10, 2))
		for i := range 11 {
			for _, c := range active {
				m := serverTestInput(2, 1)
				m.destination = M.ParseSocksaddr("192.0.2.1:80")
				if _, start := c.inputServerPacket(m); start != (i == 0) {
					t.Fatal("unexpected routing state")
				}
				(<-c.data).releaseMessage()
			}
			time.Sleep(time.Second)
		}
		synctest.Wait()
		for i, b := range input {
			if b.Len() != 0 || active[i].defragger != nil || active[i].ctx.Err() != nil {
				t.Fatal("ordinary traffic retained partial data or lost the live association")
			}
		}
		if missing.ctx.Err() == nil || s.udpConnMap[100] != nil || len(s.fragmentGC.active) != 0 || s.fragmentGC.timer != nil {
			t.Fatal("abandoned association or cleanup timer survived expiration")
		}
	})
}

func TestServerFragmentRefreshAndReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := fragmentSession(t)
		c, _ := s.udpAssociation(7, true)
		first := serverTestInput(9, 3)
		first.destination = M.ParseSocksaddr("192.0.2.1:80")
		c.inputServerPacket(first)
		stale := serverTestInput(8, 2)
		owned := stale.data
		c.inputServerPacket(stale)
		time.Sleep(8 * time.Second)
		next := serverTestInput(9, 3)
		next.fragmentID = 1
		c.inputServerPacket(next)
		time.Sleep(4 * time.Second)
		synctest.Wait()
		last := serverTestInput(9, 3)
		last.fragmentID = 2
		if dst, start := c.inputServerPacket(last); !start || !dst.IsValid() || owned.Len() != 0 {
			t.Fatal("refresh must extend only its own group")
		}
		s.dissociateUDP(7)
		replacement, fresh := s.udpAssociation(7, false)
		defer replacement.Close()
		if !fresh || replacement == c {
			t.Fatal("failed to replace earlier association")
		}
		replacement.inputServerPacket(serverTestInput(1, 2))
		c.expireServerFragments(time.Now().Unix()+100, true)
		c.Close()
		if s.udpConnMap[7] != replacement || replacement.ctx.Err() != nil {
			t.Fatal("stale cleanup closed the replacement")
		}
		replacement.closeWithError(net.ErrClosed)
		if len(s.fragmentGC.active) != 0 || s.fragmentGC.timer != nil {
			t.Fatal("timer left after close")
		}
	})
}

func TestServerFirstDatagramTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := fragmentSession(t)
		s.fragmentGC.timeout = 2 * time.Second
		waiting, _ := s.udpAssociation(1, false)
		ready, _ := s.udpAssociation(2, true)
		defer ready.Close()
		for _, c := range []*udpPacketConn{waiting, ready} {
			m := serverTestInput(1, 2)
			m.destination = M.ParseSocksaddr("192.0.2.1:53")
			c.inputServerPacket(m)
		}
		time.Sleep(time.Second)
		waiting.inputServerPacket(serverTestInput(2, 2))
		full := serverTestInput(2, 1)
		full.destination = M.ParseSocksaddr("192.0.2.2:53")
		ready.inputServerPacket(full)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if waiting.ctx.Err() == nil || waiting.defragger != nil || s.udpConnMap[1] != nil {
			t.Fatal("partial datagrams extended the first-read deadline")
		}
		if ready.ctx.Err() != nil || ready.defragger == nil {
			t.Fatal("routing handoff lost live fragments")
		}
	})
}
