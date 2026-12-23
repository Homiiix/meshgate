package speedtest

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"meshgate/pkg/control"
)

const (
	binWidth       = 100 * time.Millisecond // one throughput sample
	peakBins       = 10                     // peak = best second
	stageDiscard   = 500 * time.Millisecond // slow start of a search candidate
	batchHandshake = 3 * time.Second        // all streams of a batch open within this
	batchLife      = 27 * time.Second       // an older responder ends a stream at 30 s
)

// ErrStreamLost: a stream ended before its window did, so the result is
// incomplete.
var ErrStreamLost = errors.New("a speed test stream ended early")

// errOpen: not every stream of a batch opened in time.
var errOpen = errors.New("could not open every speed test stream")

// WindowResult is one direction measured over a time window.
type WindowResult struct {
	Mbps     float64 // sustained: mean of the 100 ms samples without the top and bottom 10%
	PeakMbps float64 // best second
	Bytes    int64   // confirmed inside the window
	Streams  int
	Complete bool // the whole window ran with every stream, and data moved
}

// MeasureWindow measures one direction ('U': to the responder, 'D': from it)
// by plan p: it finds the stream count that still gains speed, then opens
// fresh streams, discards the ramp and samples the window. Only bytes the
// receiver confirmed count. live, if set, gets each 100 ms rate. A lost stream
// returns the rate of the full window together with ErrStreamLost.
func MeasureWindow(ctx context.Context, dial Dial, dir byte, p control.SpeedPlan, live func(float64)) (WindowResult, error) {
	if err := control.ValidateSpeedPlan(p); err != nil {
		return WindowResult{}, err
	}
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	// A lossy path can keep one of many streams from opening in time: try a
	// fresh batch once before giving up.
	batch := func(n int, discard, window, settle time.Duration) ([]float64, int64, error) {
		bins, moved, err := runBatch(ctx, dial, dir, n, discard, window, settle, live)
		if errors.Is(err, errOpen) {
			bins, moved, err = runBatch(ctx, dial, dir, n, discard, window, settle, live)
		}
		return bins, moved, err
	}
	streams, err := searchStreams(p.Streams, func(n int) (float64, error) {
		bins, _, err := batch(n, stageDiscard, ms(p.StageMS)-stageDiscard, 0)
		return mean(bins), err
	})
	if err != nil {
		return WindowResult{}, err
	}
	bins, moved, err := batch(streams, ms(p.RampMS), ms(p.WindowMS), ms(p.SettleMS))
	if bins == nil {
		return WindowResult{}, err // nothing was measured, not even a zero
	}
	r := resultOf(bins, moved, streams)
	if err == nil && moved == 0 {
		err = ErrNoData
	}
	r.Complete = err == nil
	return r, err
}

// resultOf sums up a window. The peak can be below the sustained rate: a path
// with regular short stalls loses them to the trimming, but not to its best
// second.
func resultOf(bins []float64, moved int64, streams int) WindowResult {
	return WindowResult{Mbps: sustained(bins), PeakMbps: peak(bins), Bytes: moved, Streams: streams}
}

// searchStreams returns the count after which one more step gains under 10%.
// measure reports a candidate's rate. A later candidate that fails (the
// responder takes no more streams) ends the search as well.
func searchStreams(counts []int, measure func(int) (float64, error)) (int, error) {
	if len(counts) == 1 {
		return counts[0], nil
	}
	best, err := measure(counts[0])
	if err != nil {
		return 0, err
	}
	chosen := counts[0]
	for _, n := range counts[1:] {
		rate, err := measure(n)
		if err != nil || rate <= 0 || rate*10 < best*11 {
			break
		}
		chosen, best = n, rate
	}
	return chosen, nil
}

// runBatch opens n streams together, moves data for discard+window and returns
// the window's 100 ms rates and confirmed bytes. Until the rate is steady the
// window moves on, by at most settle; a rate that never is steady is measured
// over the second half of the whole time. Every stream is closed when it
// returns.
func runBatch(parent context.Context, dial Dial, dir byte, n int, discard, window, settle time.Duration, live func(float64)) ([]float64, int64, error) {
	begin := time.Now()
	ctx, cancel := context.WithDeadline(parent, begin.Add(batchLife))
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	opening, opened := context.WithDeadline(ctx, begin.Add(batchHandshake))
	defer opened()

	var moved, lost atomic.Int64
	ready, start, allLost := make(chan error, n), make(chan struct{}), make(chan struct{})
	for range n {
		wg.Go(func() {
			s, err := openStream(ctx, opening, dial, dir, n, begin)
			ready <- err
			if err != nil {
				return
			}
			defer s.close()
			select {
			case <-start:
				s.pump(ctx, dir, n, func(b uint64) { moved.Add(int64(b)) })
			case <-ctx.Done():
			}
			if ctx.Err() == nil && lost.Add(1) == int64(n) {
				close(allLost)
			}
		})
	}
	var failed error
	for range n {
		if err := <-ready; err != nil && failed == nil {
			failed = err
			cancel()
		}
	}
	if err := parent.Err(); err != nil {
		return nil, 0, err
	}
	if failed != nil {
		return nil, 0, fmt.Errorf("%w (%d asked): %w", errOpen, n, failed)
	}

	t0 := time.Now()
	close(start)
	tick := time.NewTicker(binWidth)
	defer tick.Stop()
	points := []point{{}}
	slowest := discard + window + settle
	first := discard
	for last := points[0]; ; {
		if end := discard + window; last.at >= end {
			if settle == 0 || steady(binsOf(points, first, int((end-first)/binWidth)), int(window/binWidth)) {
				break
			}
			if end >= slowest {
				discard = (end / 2).Truncate(binWidth)
				window = end - discard
				break
			}
			discard += binWidth
			continue
		}
		select {
		case <-tick.C:
		case <-allLost:
			return nil, 0, ErrStreamLost
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
		p := point{time.Since(t0), float64(moved.Load())}
		if live != nil {
			live(rate(last, p))
		}
		points, last = append(points, p), p
	}
	total := int64(bytesAt(points, discard+window) - bytesAt(points, discard))
	bins := binsOf(points, discard, int(window/binWidth))
	if lost.Load() > 0 {
		return bins, total, ErrStreamLost
	}
	return bins, total, nil
}

// steady reports whether the last n samples vary little (standard deviation
// within 5% of their mean) and are not a dip: no earlier n were over 5% faster.
func steady(bins []float64, n int) bool {
	if len(bins) < n {
		return false
	}
	last := bins[len(bins)-n:]
	m, square := mean(last), 0.0
	for _, b := range last {
		square += (b - m) * (b - m)
	}
	if m <= 0 || math.Sqrt(square/float64(n)) > 0.05*m {
		return false
	}
	for i := range len(bins) - n {
		if m < 0.95*mean(bins[i:i+n]) {
			return false
		}
	}
	return true
}

// stream is one open connection of a batch, past its handshake.
type stream struct {
	net.Conn
	payload  []byte
	windowed bool
	unhook   func() bool
}

// openStream dials and shakes hands before opening ends; ctx ending later
// closes the stream.
func openStream(ctx, opening context.Context, dial Dial, dir byte, n int, begin time.Time) (*stream, error) {
	c, err := dial(opening)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		// Closing drops what is still queued, so one batch's leftovers do not
		// share the path with the next.
		_ = tc.SetLinger(0)
	}
	s := &stream{Conn: c, unhook: context.AfterFunc(ctx, func() { _ = c.Close() })}
	s.payload, s.windowed, err = speedHandshake(c, dir, n, begin.Add(batchHandshake))
	if err != nil {
		s.close()
		return nil, err
	}
	_ = c.SetDeadline(begin.Add(batchLife))
	return s, nil
}

func (s *stream) close() {
	s.unhook()
	_ = s.Close()
}

// pump moves data until the stream or ctx ends, reporting confirmed bytes.
func (s *stream) pump(ctx context.Context, dir byte, n int, account func(uint64)) {
	if _, err := s.Write([]byte{1}); err != nil {
		return
	}
	switch {
	case s.windowed:
		receiveWithACKs(s.Conn, account)
	case dir == 'D': // a responder older than the windowed download
		buf := make([]byte, ctSpeedBlock)
		for {
			n, err := s.Read(buf)
			account(uint64(n))
			if err != nil {
				return
			}
		}
	default:
		sendWithACKs(ctx, s.Conn, s.payload, ctUploadInitial, flightShare(n), account)
	}
}

// point is the cumulative confirmed byte count at a time after the start.
type point struct {
	at    time.Duration
	bytes float64
}

func rate(a, b point) float64 { return (b.bytes - a.bytes) * 8 / (b.at - a.at).Seconds() / 1e6 }

// bytesAt interpolates between the samples around at, which spreads a late
// sample over the time it covers.
func bytesAt(points []point, at time.Duration) float64 {
	for i := 1; i < len(points); i++ {
		if a, b := points[i-1], points[i]; at <= b.at {
			return a.bytes + (b.bytes-a.bytes)*float64(at-a.at)/float64(b.at-a.at)
		}
	}
	return points[len(points)-1].bytes
}

// binsOf returns the rates of n consecutive 100 ms bins starting at from.
func binsOf(points []point, from time.Duration, n int) []float64 {
	bins := make([]float64, n)
	prev := point{from, bytesAt(points, from)}
	for i := range bins {
		at := from + time.Duration(i+1)*binWidth
		next := point{at, bytesAt(points, at)}
		bins[i] = rate(prev, next)
		prev = next
	}
	return bins
}

func mean(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	sum := 0.0
	for _, x := range v {
		sum += x
	}
	return sum / float64(len(v))
}

// sustained is the mean without the lowest and highest 10% of the samples.
func sustained(bins []float64) float64 {
	s := slices.Sorted(slices.Values(bins))
	drop := len(s) / 10
	return mean(s[drop : len(s)-drop])
}

// peak is the best second, or the whole window if that is shorter.
func peak(bins []float64) float64 {
	best := mean(bins[:min(peakBins, len(bins))])
	for i := 1; i+peakBins <= len(bins); i++ {
		best = max(best, mean(bins[i:i+peakBins]))
	}
	return best
}
