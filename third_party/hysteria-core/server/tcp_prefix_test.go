package server

import (
	"context"
	"errors"
	"io"
	"testing"
)

type prefixWriter func([]byte) (int, error)

func (w prefixWriter) Write(data []byte) (int, error) { return w(data) }

type prefixRate func(int64)

func (r prefixRate) Wait(n int64) { r(n) }

type prefixLogger struct {
	TrafficLogger
	log func(string, uint64, uint64) bool
}

func (l prefixLogger) LogTraffic(id string, tx, rx uint64) bool { return l.log(id, tx, rx) }

func TestWriteTCPPrefix(t *testing.T) {
	for _, tc := range []struct {
		name     string
		written  int
		writeErr error
		reject   bool
		want     error
	}{
		{"full", 5, nil, false, nil},
		{"short", 2, nil, false, io.ErrShortWrite},
		{"partialError", 3, io.ErrClosedPipe, false, io.ErrClosedPipe},
		{"zeroError", 0, io.ErrClosedPipe, false, io.ErrClosedPipe},
		{"zeroShort", 0, nil, false, io.ErrShortWrite},
		{"rejected", 5, nil, true, errDisconnect},
		{"rejectedPartial", 3, io.ErrClosedPipe, true, errDisconnect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var waits, writes, charges int
			rate := prefixRate(func(n int64) {
				waits++
				if n != 5 || writes != 0 {
					t.Fatalf("wait(%d) after %d writes", n, writes)
				}
			})
			dst := prefixWriter(func(data []byte) (int, error) {
				writes++
				if string(data) != "hello" {
					t.Fatal("wrong data")
				}
				return tc.written, tc.writeErr
			})
			logger := prefixLogger{log: func(id string, tx, rx uint64) bool {
				charges++
				if writes != 1 || id != "user" || tx != uint64(tc.written) || rx != 0 {
					t.Fatalf("wrong charge %q %d/%d", id, tx, rx)
				}
				return !tc.reject
			}}
			stats := &StreamStats{AuthID: "user"}
			err := writeTCPPrefix(context.Background(), dst, []byte("hello"), stats, logger, rate)
			if !errors.Is(err, tc.want) || waits != 1 || writes != 1 || charges != min(tc.written, 1) || stats.Tx.Load() != uint64(tc.written) {
				t.Fatalf("err=%v waits=%d writes=%d charges=%d tx=%d", err, waits, writes, charges, stats.Tx.Load())
			}
		})
	}
}

func TestWriteTCPPrefixCanceledWhileWaiting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := writeTCPPrefix(ctx, nil, []byte("hello"), &StreamStats{}, nil, prefixRate(func(int64) { cancel() }))
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
