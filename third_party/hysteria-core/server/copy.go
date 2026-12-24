package server

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"
)

var errDisconnect = errors.New("traffic logger requested disconnect")

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// writeTCPPrefix handles application bytes already read by the request hook.
// Like sing 36ef201 common/bufio/copy.go, count the cached data on forwarding.
// These bytes never enter copyTwoWayEx, so wait and charge exactly once here.
func writeTCPPrefix(ctx context.Context, dst io.Writer, data []byte, stats *StreamStats, logger TrafficLogger, rate TCPRateLimiter) error {
	if rate != nil {
		rate.Wait(int64(len(data)))
	}
	// The session may have been revoked while waiting for tokens.
	if err := ctx.Err(); err != nil {
		return err
	}
	n, err := dst.Write(data)
	if n > 0 && n <= len(data) {
		stats.LastActiveTime.Store(time.Now())
		stats.Tx.Add(uint64(n))
		if logger != nil && !logger.LogTraffic(stats.AuthID, uint64(n), 0) {
			return errDisconnect
		}
	}
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func copyBufferLog(dst io.Writer, src io.Reader, log func(n uint64) bool) error {
	bufp := copyBufPool.Get().(*[]byte)
	buf := *bufp
	defer copyBufPool.Put(bufp)

	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			if !log(uint64(nr)) {
				// Log returns false, which means that the client should be disconnected
				return errDisconnect
			}
			_, ew := dst.Write(buf[0:nr])
			if ew != nil {
				return ew
			}
		}
		if er != nil {
			if er == io.EOF {
				// EOF should not be considered as an error
				return nil
			}
			return er
		}
	}
}

func copyTwoWayEx(id string, serverRw, remoteRw io.ReadWriter, l TrafficLogger, stats *StreamStats, rate TCPRateLimiter) error {
	errChan := make(chan error, 2)
	go func() {
		errChan <- copyBufferLog(serverRw, remoteRw, func(n uint64) bool {
			if rate != nil {
				rate.Wait(int64(n))
			}
			stats.LastActiveTime.Store(time.Now())
			stats.Rx.Add(n)
			return l.LogTraffic(id, 0, n)
		})
	}()
	go func() {
		errChan <- copyBufferLog(remoteRw, serverRw, func(n uint64) bool {
			if rate != nil {
				rate.Wait(int64(n))
			}
			stats.LastActiveTime.Store(time.Now())
			stats.Tx.Add(n)
			return l.LogTraffic(id, n, 0)
		})
	}()
	// Block until one of the two goroutines returns
	return <-errChan
}

// copyTwoWay is the "fast-path" version of copyTwoWayEx that does not log traffic or update stream stats.
// It uses the built-in io.Copy instead of our own copyBufferLog.
func copyTwoWay(serverRw, remoteRw io.ReadWriter) error {
	errChan := make(chan error, 2)
	go func() {
		_, err := io.Copy(serverRw, remoteRw)
		errChan <- err
	}()
	go func() {
		_, err := io.Copy(remoteRw, serverRw)
		errChan <- err
	}()
	// Block until one of the two goroutines returns
	return <-errChan
}
