package tuic

import (
	"context"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// Packet streams can arrive concurrently. Select the first destination and
// enqueue its packet under the same lock, including when fragments finish
// out of order or a later datagram completes first.
func (c *udpPacketConn) inputServerPacket(m *udpMessage) (M.Socksaddr, bool) {
	c.serverInputAccess.Lock()
	defer c.serverInputAccess.Unlock()
	if c.ctx.Err() != nil {
		m.releaseMessage()
		return M.Socksaddr{}, false
	}
	if m.fragmentTotal > 1 {
		if c.defragger == nil {
			c.defragger = newUDPDefragger()
			c.serverGC.add(c)
		}
		id := m.packetID
		m = c.defragger.feed(m)
		if m == nil {
			// Read the actual deadline after the LRU refresh. Its Range
			// operation doesn't evict or extend expired items.
			if item, until, ok := c.defragger.packetMap.LoadWithExpire(id); ok {
				item.serverExpires = until.Unix()
			}
			return M.Socksaddr{}, false
		}
		c.defragger.packetMap.Delete(id)
	}
	// The reader may return m to the pool as soon as it is published.
	destination := m.destination
	select {
	case c.data <- m:
		if !c.serverRouted {
			c.serverRouted = true
			return destination, true
		}
	default:
		m.releaseMessage()
	}
	return M.Socksaddr{}, false
}

// Like wind-tuic 0.5.0 server/association.rs, share one cleanup timer per
// QUIC connection. Only associations that have seen fragments participate.
// Ordinary packets never acquire this lock or renew incomplete packets.
type serverFragmentGC struct {
	mu      sync.Mutex
	active  map[*udpPacketConn]time.Time
	timeout time.Duration
	timer   *time.Timer
}

func (g *serverFragmentGC) add(c *udpPacketConn) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active == nil {
		g.active = make(map[*udpPacketConn]time.Time)
	}
	// Until routing starts there is no canceler.PacketConn reader. Honor
	// its normal first-read timeout even if more partial groups arrive.
	var deadline time.Time
	if !c.serverRouted && g.timeout > 0 {
		deadline = time.Now().Add(g.timeout)
	}
	g.active[c] = deadline
	if g.timer == nil {
		g.timer = time.AfterFunc(time.Second, g.sweep)
	}
}

func (g *serverFragmentGC) remove(c *udpPacketConn) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.active, c)
	if len(g.active) == 0 && g.timer != nil && g.timer.Stop() {
		g.timer = nil
	}
}

func (g *serverFragmentGC) sweep() {
	// Input and close take the association lock before g.mu. Never hold
	// g.mu while waiting for an association, or looking up a session ID.
	g.mu.Lock()
	type entry struct {
		conn    *udpPacketConn
		timeout bool
	}
	now := time.Now()
	pending := make([]entry, 0, len(g.active))
	for c, deadline := range g.active {
		pending = append(pending, entry{c, !deadline.IsZero() && !now.Before(deadline)})
	}
	g.mu.Unlock()

	for _, p := range pending {
		p.conn.expireServerFragments(now.Unix(), p.timeout)
	}

	g.mu.Lock()
	if len(g.active) == 0 {
		g.timer = nil
	} else {
		g.timer.Reset(time.Second)
	}
	g.mu.Unlock()
}

func (c *udpPacketConn) expireServerFragments(now int64, timeout bool) {
	c.serverInputAccess.Lock()
	if c.defragger == nil {
		c.serverInputAccess.Unlock()
		return
	}
	var expired []uint16
	var live bool
	c.defragger.packetMap.Range(func(id uint16, item *packetItem) {
		if item.serverExpires <= now || (timeout && !c.serverRouted) {
			expired = append(expired, id)
		} else {
			live = true
		}
	})
	// Range holds the LRU mutex. Delete afterwards to release each
	// fragment through the same eviction hook as normal expiration.
	for _, id := range expired {
		c.defragger.packetMap.Delete(id)
	}
	if !live {
		c.serverGC.remove(c)
		c.defragger = nil
	}
	// Before the first complete datagram no routing handler exists to
	// expire this association. Retire it before allowing another input.
	unrouted := !live && !c.serverRouted
	if unrouted {
		c.cancel(context.DeadlineExceeded)
	}
	c.serverInputAccess.Unlock()
	if unrouted {
		c.Close()
	}
}
