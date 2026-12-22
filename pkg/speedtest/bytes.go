package speedtest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Dial opens one connection to a speed responder: over TCP, or through a
// tunnel engine's local socket.
type Dial func(ctx context.Context) (net.Conn, error)

// Transfer is a size-bounded measurement in one direction.
type Transfer struct {
	Mbps     float64 `json:"mbps"`
	Bytes    int64   `json:"bytes"` // bytes the far end confirmed (upload) or this end received (download)
	Seconds  float64 `json:"seconds"`
	Complete bool    `json:"complete"` // every requested byte moved within the limit
}

// ErrNoData: the streams opened but nothing moved through them in time.
// That is a measurement (0 Mbps), unlike a responder that cannot be reached.
var ErrNoData = errors.New("no data moved")

// measureStartWait bounds the wait for the first confirmed bytes after the
// streams are open (a thin or lossy tunnel can be slow to start).
const measureStartWait = 8 * time.Second

// MeasureBytes moves total bytes in one direction ('U': to the responder,
// 'D': from it) over parallel streams, like sending or fetching a file of
// that size, and reports the rate. It stops at limit after the first bytes
// arrive; then the rate is what moved so far and Complete is false. The
// responder ends a stream 30 s after it starts, so limit stays below that.
func MeasureBytes(parent context.Context, dial Dial, dir byte, total int64, streams int, limit time.Duration) (Transfer, error) {
	if streams <= 0 {
		streams = 4
	}
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()
	var moved atomic.Int64
	firstData := make(chan struct{})
	var first sync.Once
	account := func(n uint64) {
		moved.Add(int64(n))
		first.Do(func() { close(firstData) })
	}
	ready := make(chan error, streams)
	initialFlight := uint64(max(ctSpeedBlock, ctUploadInitial/streams))
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := dial(ctx)
			if err != nil {
				ready <- err
				return
			}
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stop()
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			payload, windowed, err := speedHandshake(c, dir, 0, time.Now().Add(8*time.Second))
			ready <- err
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(measureStartWait + limit + 5*time.Second))
			if _, err := c.Write([]byte{1}); err != nil {
				return
			}
			switch {
			case windowed:
				receiveWithACKs(c, account)
			case dir == 'D':
				buf := make([]byte, ctSpeedBlock)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						account(uint64(n))
					}
					if err != nil {
						return
					}
				}
			default:
				sendWithACKs(ctx, c, payload, initialFlight, ctUploadMax, account)
			}
		}()
	}
	// Start on the first usable stream; the others join when they are open.
	var firstErr error
	opened := false
	for i := 0; i < streams && !opened; i++ {
		if err := <-ready; err == nil {
			opened = true
		} else if firstErr == nil {
			firstErr = err
		}
	}
	if !opened {
		return Transfer{}, fmt.Errorf("could not open a speed test stream: %w", firstErr)
	}
	wait := time.NewTimer(measureStartWait)
	defer wait.Stop()
	select {
	case <-firstData:
	case <-ctx.Done():
		return Transfer{}, ctx.Err()
	case <-wait.C:
		return Transfer{}, fmt.Errorf("%w within %v", ErrNoData, measureStartWait)
	}
	t0 := time.Now()
	end := time.NewTimer(limit)
	defer end.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
wait:
	for moved.Load() < total {
		select {
		case <-tick.C:
		case <-end.C:
			break wait
		case <-ctx.Done():
			return Transfer{}, ctx.Err()
		}
	}
	elapsed := time.Since(t0).Seconds()
	n := moved.Load()
	if elapsed <= 0 || n <= 0 {
		return Transfer{}, ErrNoData
	}
	return Transfer{Mbps: float64(n) * 8 / elapsed / 1e6, Bytes: n, Seconds: elapsed, Complete: n >= total}, nil
}
