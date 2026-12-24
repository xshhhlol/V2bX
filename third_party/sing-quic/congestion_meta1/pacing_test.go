package congestion

import (
	"testing"
	"time"

	"github.com/sagernet/quic-go/monotime"
)

func TestControlPacketPacing(t *testing.T) {
	for _, reno := range []bool{false, true} {
		c := NewCubicSender(DefaultClock{TimeFunc: time.Now}, 1200, reno)
		now := monotime.Now()
		c.OnPacketSent(now, 0, 1, 48, false)
		if !c.pacer.lastSentTime.IsZero() {
			t.Fatalf("reno=%v: ACK-only packet consumed pacing budget", reno)
		}
		c.OnPacketSent(now, 0, 2, 1200, true)
		if c.pacer.lastSentTime != now {
			t.Fatal("data packet was not paced")
		}
	}
}
