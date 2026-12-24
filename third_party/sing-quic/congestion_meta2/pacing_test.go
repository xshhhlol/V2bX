package congestion

import (
	"testing"
	"time"

	"github.com/sagernet/quic-go/monotime"
)

func TestBBRControlPacketPacing(t *testing.T) {
	b := NewBbrSenderWithProfile(1200, ProfileStandard)
	b.minRtt = time.Millisecond * 30
	now := monotime.Now()
	b.OnPacketSent(now, 0, 1, 48, false)
	if !b.pacer.lastSentTime.IsZero() {
		t.Fatal("ACK-only packet consumed pacing budget")
	}
	b.OnPacketSent(now, 0, 2, 1200, true)
	if b.pacer.lastSentTime != now {
		t.Fatal("data packet was not paced")
	}
}

func TestProbeRTTRequiresNewRound(t *testing.T) {
	b := NewBbrSenderWithProfile(1200, ProfileStandard)
	b.lastSentPacket = 12
	b.currentRoundTripEnd = 9
	now := monotime.Now()
	b.maybeEnterOrExitProbeRtt(now, false, true)
	after := now.Add(probeRttTime + time.Millisecond)
	b.maybeEnterOrExitProbeRtt(after, b.updateRoundTripCounter(12), false)
	if b.mode != bbrModeProbeRtt {
		t.Fatal("old ACK ended ProbeRTT")
	}
	b.lastSentPacket = 13
	b.maybeEnterOrExitProbeRtt(after, b.updateRoundTripCounter(13), false)
	if b.mode == bbrModeProbeRtt {
		t.Fatal("new round did not complete ProbeRTT")
	}
}

func TestAckAggregationSampleRound(t *testing.T) {
	m := newMaxAckHeightTracker(10)
	now := monotime.Now()
	m.Update(0, false, 7, 12, 10, now, 1200)
	m.Update(0, false, 7, 12, 11, now.Add(time.Millisecond), 1200)
	if r := m.maxAckHeightFilter.GetBest().round; r != 7 {
		t.Fatalf("ACK sample round %d, want 7", r)
	}
}
