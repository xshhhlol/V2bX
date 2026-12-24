package server

import (
	"time"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

// Incoming datagrams can be reordered across packet IDs. As in sing-quic
// 4e091c6 hysteria2/packet.go, track several groups and release payloads on
// completion. Scope IDs to their destination and bound each association. The
// client defragger and both senders' MTU and fragmentation rules are unchanged.
const (
	maxFragmentGroups       = 8
	maxFragmentBytes        = 128 << 10 // retained datagram bytes, including headers
	fragmentLifetime        = 5 * time.Second
	fragmentDuplicateWindow = 250 * time.Millisecond
)

type udpFragmentWindow struct {
	groups [maxFragmentGroups]udpFragmentGroup
	bytes  int
}

type udpFragmentGroup struct {
	addr     string
	id       uint16
	count    uint8 // zero marks a free slot
	received uint8
	until    time.Time
	parts    [][]byte // nil for a completed group, retaining only its short-lived identity
	payload  int
	bytes    int
}

func (e *udpSessionEntry) reassemble(msg *protocol.UDPMessage, now time.Time) *protocol.UDPMessage {
	if msg.FragID >= msg.FragCount || len(msg.Data) == 0 || msg.Size() > maxFragmentBytes {
		return nil
	}
	e.connLock.Lock()
	defer e.connLock.Unlock()
	if e.closed {
		return nil
	}
	if e.fragments == nil {
		e.fragments = &udpFragmentWindow{}
	}
	return e.fragments.feed(msg, now)
}

func (e *udpSessionEntry) expireFragments(now time.Time) {
	// A UDP dial may hold connLock. Never make other sessions wait for it
	// under the manager's read lock. Incoming fragments also enforce expiry.
	if !e.connLock.TryLock() {
		return
	}
	if w := e.fragments; w != nil && w.expire(now) {
		e.fragments = nil
	}
	e.connLock.Unlock()
}

func (w *udpFragmentWindow) clear(g *udpFragmentGroup) {
	w.bytes -= g.bytes
	*g = udpFragmentGroup{}
}

// expire returns true when the whole window can be released.
func (w *udpFragmentWindow) expire(now time.Time) bool {
	empty := true
	for i := range w.groups {
		g := &w.groups[i]
		if g.count == 0 {
			continue
		}
		if !now.Before(g.until) {
			w.clear(g)
		} else {
			empty = false
		}
	}
	return empty
}

// Prefer unused slots, then completed identities, then the oldest unfinished
// packet. A duplicate never extends the lifetime of a partial or completed ID.
func (w *udpFragmentWindow) slot(msg *protocol.UDPMessage) *udpFragmentGroup {
	var free, completed, oldest *udpFragmentGroup
	for i := range w.groups {
		g := &w.groups[i]
		switch {
		case g.count == 0:
			free = g
		case g.id == msg.PacketID && g.addr == msg.Addr:
			// A changed count starts a new packet. Never combine incompatible sets.
			if g.count != msg.FragCount {
				w.clear(g)
			}
			return g
		case g.parts == nil:
			if completed == nil || g.until.Before(completed.until) {
				completed = g
			}
		case oldest == nil || g.until.Before(oldest.until):
			oldest = g
		}
	}
	if free != nil {
		return free
	}
	if completed != nil {
		oldest = completed
	}
	w.clear(oldest)
	return oldest
}

func (w *udpFragmentWindow) feed(msg *protocol.UDPMessage, now time.Time) *protocol.UDPMessage {
	w.expire(now)
	g := w.slot(msg)
	if g.count == 0 {
		*g = udpFragmentGroup{addr: msg.Addr, id: msg.PacketID, count: msg.FragCount, until: now.Add(fragmentLifetime), parts: make([][]byte, msg.FragCount)}
	} else if g.parts == nil || g.parts[msg.FragID] != nil {
		return nil
	}
	charge := msg.Size()
	if w.bytes+charge > maxFragmentBytes {
		// Drop this incomplete packet rather than letting it grow unbounded
		// or discarding other groups which may be about to complete.
		w.clear(g)
		return nil
	}
	g.parts[msg.FragID] = msg.Data
	g.received++
	g.payload += len(msg.Data)
	g.bytes += charge
	w.bytes += charge
	if g.received != g.count {
		return nil
	}

	data := make([]byte, g.payload)
	off := 0
	for _, part := range g.parts {
		off += copy(data[off:], part)
	}
	w.clear(g)
	*g = udpFragmentGroup{addr: msg.Addr, id: msg.PacketID, count: msg.FragCount, until: now.Add(fragmentDuplicateWindow)}
	msg.Data, msg.FragID, msg.FragCount = data, 0, 1
	return msg
}
