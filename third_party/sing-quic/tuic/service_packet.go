package tuic

import (
	"encoding/binary"
	"io"
	"net/netip"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

func (s *serverSession[U]) loopMessages() {
	select {
	case <-s.connDone:
		return
	case <-s.authDone:
	}
	for {
		message, err := s.quicConn.ReceiveDatagram(s.ctx)
		if err != nil {
			s.closeWithError(E.Cause(err, "receive message"))
			return
		}
		hErr := s.handleMessage(message)
		if hErr != nil {
			s.closeWithError(E.Cause(hErr, "handle message"))
			return
		}
	}
}

func (s *serverSession[U]) handleMessage(data []byte) error {
	if len(data) < 2 {
		return E.New("invalid message")
	}
	if data[0] != Version {
		return E.New("unknown version ", data[0])
	}
	switch data[1] {
	case CommandPacket:
		message := allocMessage()
		err := decodeServerDatagram(message, data[2:])
		if err != nil {
			message.releaseMessage()
			return E.Cause(err, "decode UDP message")
		}
		s.handleUDPMessage(message, false)
		return nil
	case CommandHeartbeat:
		return nil
	default:
		return E.New("unknown command ", data[0])
	}
}

// Native TUIC v5 datagrams already contain a complete message. As in the
// standalone Hy2 server, read fixed-size fields directly from that slice.
// Keep name parsing, empty fragment addresses and unknown types on the
// existing serializer so their handling stays identical to older clients.
func decodeServerDatagram(m *udpMessage, data []byte) error {
	const addressOffset = 8 // association, packet, fragment count/ID and size
	if len(data) <= addressOffset {
		return io.ErrUnexpectedEOF
	}
	var ipBytes int
	switch data[addressOffset] {
	case 0x01:
		ipBytes = 4
	case 0x02:
		ipBytes = 16
	default:
		return decodeUDPMessage(m, data)
	}
	portOffset := addressOffset + 1 + ipBytes
	if len(data) != portOffset+2+int(binary.BigEndian.Uint16(data[6:])) {
		return io.ErrUnexpectedEOF
	}
	ip, _ := netip.AddrFromSlice(data[addressOffset+1 : portOffset])
	m.sessionID = binary.BigEndian.Uint16(data)
	m.packetID = binary.BigEndian.Uint16(data[2:])
	m.fragmentTotal, m.fragmentID = data[4], data[5]
	m.destination = M.Socksaddr{Addr: ip.Unmap(), Port: binary.BigEndian.Uint16(data[portOffset:])}
	m.data = buf.As(data[portOffset+2:])
	return nil
}

func (s *serverSession[U]) handleUDPMessage(message *udpMessage, udpStream bool) {
	// Match defragger.feed's discard rule before registering a timer or
	// refreshing a different group with the same ID.
	if message.fragmentTotal > 1 && message.fragmentID >= message.fragmentTotal {
		message.releaseMessage()
		return
	}
	udpConn, _ := s.udpAssociation(message.sessionID, udpStream)
	if udpConn == nil {
		message.releaseMessage()
		return
	}
	// The first Packet selects TUIC v5's return transport, even if it is a
	// fragment with ATYP_NONE. Only the first complete datagram selects
	// the route (Mihomo v1.19.35, transport/tuic/v5/server.go and frag.go).
	if destination, start := udpConn.inputServerPacket(message); start {
		select {
		case <-s.connDone:
			return
		case <-udpConn.ctx.Done():
			return
		default:
		}
		newCtx, newConn := canceler.NewPacketConn(udpConn.ctx, udpConn, s.udpTimeout)
		go s.handler.NewPacketConnectionEx(newCtx, newConn, M.SocksaddrFromNet(s.quicConn.RemoteAddr()).Unwrap(), destination, nil)
	}
}

// Packet streams can arrive concurrently for one association. Keep established
// datagrams on the read path and publish only one handler for a new ID.
func (s *serverSession[U]) udpAssociation(sessionID uint16, udpStream bool) (*udpPacketConn, bool) {
	s.udpAccess.RLock()
	conn := s.udpConnMap[sessionID]
	s.udpAccess.RUnlock()
	if conn != nil && !common.Done(conn.ctx) {
		return conn, false
	}
	s.udpAccess.Lock()
	defer s.udpAccess.Unlock()
	select {
	case <-s.connDone:
		return nil, false
	default:
	}
	if conn = s.udpConnMap[sessionID]; conn != nil && !common.Done(conn.ctx) {
		return conn, false
	}
	// Capture only the new connection. Established datagrams never allocate
	// storage for the cleanup closure.
	var created *udpPacketConn
	created = newUDPPacketConn(auth.ContextWithUser(s.ctx, s.authUser), s.quicConn, udpStream, true, func() {
		s.udpAccess.Lock()
		// A late close from an old handler must not remove a reused ID.
		if s.udpConnMap[sessionID] == created {
			delete(s.udpConnMap, sessionID)
		}
		s.udpAccess.Unlock()
	})
	created.sessionID = sessionID
	created.serverGC = &s.fragmentGC
	s.udpConnMap[sessionID] = created
	return created, true
}

func (s *serverSession[U]) dissociateUDP(sessionID uint16) {
	s.udpAccess.Lock()
	conn := s.udpConnMap[sessionID]
	delete(s.udpConnMap, sessionID)
	s.udpAccess.Unlock()
	if conn != nil {
		conn.closeWithError(E.New("remote closed"))
	}
}
