package qtls

import (
	"errors"
	"io"
	"net"
	"testing"

	"github.com/sagernet/quic-go"
)

func TestStreamCloseErrors(t *testing.T) {
	for _, remote := range []bool{false, true} {
		stream := &quic.StreamError{Remote: remote}
		err := WrapError(stream)
		if !errors.Is(err, stream) || !errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) == remote {
			t.Fatalf("incorrect close for remote=%v: %v", remote, err)
		}
	}
	failure := &quic.StreamError{ErrorCode: 1}
	if WrapError(failure) != failure || WrapError(nil) != nil {
		t.Fatal("unexpected wrapping of stream failure or nil")
	}
}
