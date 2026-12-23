// Package auditpacket identifies UDP metadata before forwarding.
package auditpacket

import (
	"bytes"
	"context"
	"encoding/binary"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	M "github.com/sagernet/sing/common/metadata"
)

// Inspector belongs to one sequential UDP writer. Keep at most eight QUIC
// Initial packets' crypto fragments for one destination and connection ID.
type Inspector struct {
	destination  M.Socksaddr
	connectionID []byte
	fragments    any
	packets      int
}

func (s *Inspector) Inspect(destination M.Socksaddr, payload []byte, protocols bool) (domain, protocol string) {
	// Ordinary datagrams cannot contribute to a QUIC Initial. Leave any
	// fragments pending for the next Initial on this association.
	longHeader := len(payload) > 6 && payload[0]&0xc0 == 0xc0
	if !longHeader && !protocols {
		return "", ""
	}
	ctx := context.Background()
	var m adapter.InboundContext
	if longHeader {
		idLength := int(payload[5])
		if idLength > 0 && idLength <= 20 && len(payload) >= 6+idLength {
			id := payload[6 : 6+idLength]
			if s.destination != destination || !bytes.Equal(s.connectionID, id) || s.packets >= 8 {
				s.fragments = nil
				s.packets = 0
				s.destination = destination
				s.connectionID = append(s.connectionID[:0], id...)
			}
			m.SniffContext = s.fragments
			_ = sniff.QUICClientHello(ctx, &m, payload)
			s.fragments = m.SniffContext
			if s.fragments == nil {
				s.packets = 0
			} else {
				s.packets++
			}
			if m.Protocol != "" {
				return m.Domain, m.Protocol
			}
		}
	}
	if !protocols {
		return "", ""
	}

	// Keep the original precedence. Direct calls let the compiler keep
	// InboundContext on the stack instead of escaping via a function slice.
	if sniff.UDPTracker(ctx, &m, payload) == nil ||
		sniff.STUNMessage(ctx, &m, payload) == nil ||
		sniff.DTLSRecord(ctx, &m, payload) == nil ||
		sniff.UTP(ctx, &m, payload) == nil ||
		sniff.NTP(ctx, &m, payload) == nil {
		return m.Domain, m.Protocol
	}

	// Leave answer/authority validation to the parser. It uses decoded
	// lengths, which may differ from header counts on a truncated query.
	if possibleDNSQuery(payload) && sniff.DomainNameQuery(ctx, &m, payload) == nil {
		return m.Domain, m.Protocol
	}
	return "", ""
}

func possibleDNSQuery(packet []byte) bool {
	// The 12-byte header must be followed by at least a root label.
	if len(packet) < 13 || packet[2]&0x80 != 0 {
		return false
	}
	// Every non-final question needs at least 1 name byte, 2 for QTYPE
	// and 2 for QCLASS. miekg/dns accepts EOF immediately after the last
	// name or QTYPE. Keep those queries, but avoid growing a question slice
	// for hundreds of zero bytes in an unrelated UDP payload.
	count := int(binary.BigEndian.Uint16(packet[4:6]))
	return count > 0 && (count-1)*5 <= len(packet)-13
}
