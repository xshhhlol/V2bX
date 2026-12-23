package auditpacket

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	M "github.com/sagernet/sing/common/metadata"
)

func TestDNSQuerySizeMatchesParser(t *testing.T) {
	// Use root questions, the shortest possible encoding. Include EOF
	// after the final name or type, as well as every partial field.
	for count := 0; count < 16; count++ {
		for size := 12; size <= 12+5*count+4; size++ {
			p := make([]byte, size)
			binary.BigEndian.PutUint16(p[4:], uint16(count))
			var m adapter.InboundContext
			_ = sniff.DomainNameQuery(context.Background(), &m, p)
			if m.Protocol == "dns" && !possibleDNSQuery(p) {
				t.Fatalf("filtered a recognized query: count=%d size=%d", count, size)
			}
		}
	}
	p := make([]byte, 1024)
	binary.BigEndian.PutUint16(p[4:], 0x5200)
	if possibleDNSQuery(p) {
		t.Fatal("impossible question count reached the DNS decoder")
	}
}

func TestInspectDatagrams(t *testing.T) {
	d := M.ParseSocksaddr("192.0.2.4:443")
	var inspector Inspector
	for _, tc := range []struct{ data, proto string }{
		{"00000417271019800000000078e90560", "bittorrent"},
		{"0100000000000000000000000000000000000000", "bittorrent"},
		{"000100002112a442000000000000000000000000", "stun"},
		{"16fefd00000000000000000000", "dtls"},
		{"230000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "ntp"},
		{"123401000001000000000000076578616d706c6503636f6d0000010001", "dns"},
		// Header counts may disagree with the decoded sections at EOF.
		{"123401000001000100000000076578616d706c6503636f6d0000010001", "dns"},
		{"123401000001000000010000076578616d706c6503636f6d0000010001", "dns"},
		{"123481000001000000000000076578616d706c6503636f6d0000010001", ""},
		{"1234010000010000000000000765", ""},
		{"", ""},
	} {
		data, err := hex.DecodeString(tc.data)
		if err != nil {
			t.Fatal(err)
		}
		if _, p := inspector.Inspect(d, data, false); p != "" {
			t.Errorf("domain-only inspection unexpectedly detected %s", p)
		}
		if _, p := inspector.Inspect(d, data, true); p != tc.proto {
			t.Errorf("got %q, want %q for %s", p, tc.proto, tc.data)
		}
	}
}
