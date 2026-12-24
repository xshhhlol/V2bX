package tuic

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// TUIC v5 Packet (tuic-protocol/tuic SPEC.md). As in Mihomo v1.19.35
// transport/tuic/v5/frag.go, reuse a single send buffer across fragments.
// Keep sing-quic's packet ID and payload stride, including on MTU retries.
func (c *udpPacketConn) writeServerPacket(packetID uint16, payload []byte, dst M.Socksaddr, send func([]byte) error) error {
	mtu := int(c.serverMTU.Load())
	if c.udpStream {
		mtu = 0 // A unidirectional stream carries the full UDP payload.
	}
	err := sendServerFragments(c.sessionID, packetID, payload, dst, mtu, send)
	if err == nil || c.udpStream {
		return err
	}
	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) {
		return err
	}
	mtu = int(tooLarge.MaxDatagramPayloadSize) - 3
	if mtu <= 10+AddressSerializer.AddrPortLen(dst) {
		return err
	}
	c.serverMTU.Store(int32(mtu))
	return sendServerFragments(c.sessionID, packetID, payload, dst, mtu, send)
}

// send consumes a frame synchronously. Neither the borrowed payload nor its
// fragments need a pooled udpMessage, and later fragments carry only ATYP_NONE.
func sendServerFragments(sessionID, packetID uint16, payload []byte, dst M.Socksaddr, mtu int, send func([]byte) error) error {
	header := 10 + AddressSerializer.AddrPortLen(dst)
	stride, total := len(payload), 1
	if mtu > header && stride > mtu-header {
		stride = mtu - header
		total = (len(payload) + stride - 1) / stride
		if total > math.MaxUint8 {
			return errors.New("TUIC packet exceeds 255 fragments")
		}
	}
	wire := buf.Get(header + stride)
	if wire == nil {
		wire = make([]byte, header+stride)
	} else {
		defer buf.Put(wire)
	}
	wire[0], wire[1] = Version, CommandPacket
	binary.BigEndian.PutUint16(wire[2:4], sessionID)
	binary.BigEndian.PutUint16(wire[4:6], packetID)
	wire[6] = byte(total)
	switch {
	case dst.IsIP():
		wire[10] = 0x01
		if dst.IsIPv6() {
			wire[10] = 0x02
		}
		copy(wire[11:header-2], dst.Addr.AsSlice())
	case dst.IsDomain():
		wire[10], wire[11] = 0x00, byte(len(dst.Fqdn))
		copy(wire[12:header-2], dst.Fqdn)
	default:
		wire[10] = 0xff
	}
	if dst.IsValid() {
		binary.BigEndian.PutUint16(wire[header-2:header], dst.Port)
	}
	for i := range total {
		if i > 0 {
			wire[10], header = 0xff, 11
		}
		size := min(len(payload), stride)
		wire[7] = byte(i)
		binary.BigEndian.PutUint16(wire[8:10], uint16(size))
		copy(wire[header:], payload[:size])
		if err := send(wire[:header+size]); err != nil {
			return err
		}
		payload = payload[size:]
	}
	return nil
}

func (c *udpPacketConn) sendServerFrame(frame []byte) error {
	if !c.udpStream {
		return c.quicConn.SendDatagram(frame)
	}
	stream, err := c.quicConn.OpenUniStream()
	if err != nil {
		return err
	}
	stop := context.AfterFunc(c.ctx, func() { _ = stream.SetWriteDeadline(time.Now()) })
	defer stop()
	defer stream.Close()
	_, err = stream.Write(frame)
	return err
}

func (c *udpPacketConn) releaseServerPackets() {
	c.serverInputAccess.Lock()
	defer c.serverInputAccess.Unlock()
	if c.defragger != nil {
		c.serverGC.remove(c)
		c.defragger.packetMap.Range(func(_ uint16, item *packetItem) {
			releaseMessages(item.messages)
		})
		c.defragger = nil
	}
	// Readers retain ownership of anything they already took from the channel.
	for {
		select {
		case packet := <-c.data:
			packet.releaseMessage()
		default:
			return
		}
	}
}
