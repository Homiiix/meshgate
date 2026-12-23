package speedtest

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshgate/pkg/control"
)

func near(a, b float64) bool { return math.Abs(a-b) <= 1e-6*math.Max(1, math.Abs(b)) }

// at builds cumulative byte points from per-100 ms rates in Mbps.
func at(rates ...float64) []point {
	ps := []point{{}}
	for i, r := range rates {
		ps = append(ps, point{time.Duration(i+1) * binWidth, ps[i].bytes + r*1e6/8*binWidth.Seconds()})
	}
	return ps
}

func TestWindowStats(t *testing.T) {
	flat := func(n int, v float64) []float64 {
		out := make([]float64, n)
		for i := range out {
			out[i] = v
		}
		return out
	}
	ramp := []float64{10, 50, 200, 600, 1200}
	for _, c := range []struct {
		name            string
		window          []float64
		sustained, peak float64
	}{
		{"steady", flat(20, 2000), 2000, 2000},
		{"single spike", append(flat(19, 1000), 9000), 1000, 1800},
		{"single stall", append(flat(19, 1000), 0), 1000, 1000},
		{"long stall counts", append(flat(10, 1000), flat(10, 0)...), 500, 1000},
		{"short window has no trim and one peak", []float64{100, 200, 300, 400, 500}, 300, 300},
		{"all zero", flat(15, 0), 0, 0},
	} {
		bins := binsOf(at(append(append([]float64(nil), ramp...), c.window...)...), time.Duration(len(ramp))*binWidth, len(c.window))
		if len(bins) != len(c.window) || !near(bins[0], c.window[0]) {
			t.Fatalf("%s: the ramp leaked into the window: %v", c.name, bins)
		}
		if got := sustained(bins); !near(got, c.sustained) {
			t.Errorf("%s: sustained %v, want %v", c.name, got, c.sustained)
		}
		if got := peak(bins); !near(got, c.peak) {
			t.Errorf("%s: peak %v, want %v", c.name, got, c.peak)
		}
	}
	// 20 bins drop the 2 lowest and 2 highest.
	bins := []float64{0, 1, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 90, 99}
	if got := sustained(bins); !near(got, 5) {
		t.Errorf("trimmed mean %v, want 5", got)
	}
	if bins[0] != 0 || bins[19] != 99 {
		t.Error("sustained reordered its input, peak needs the original order")
	}
}

func TestSteady(t *testing.T) {
	for _, c := range []struct {
		name string
		bins []float64
		want bool
	}{
		{"flat", []float64{100, 101, 99, 100, 100}, true},
		{"too few samples", []float64{100, 100, 100, 100}, false},
		{"still rising", []float64{100, 120, 140, 160, 180}, false},
		{"rose, then flat", []float64{10, 50, 90, 100, 101, 99, 100, 100}, true},
		{"flat, but in a dip", []float64{200, 200, 200, 200, 200, 100, 100, 100, 100, 100}, false},
		{"stalled", []float64{0, 0, 0, 0, 0}, false},
	} {
		if got := steady(c.bins, 5); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// With SettleMS a window starts over until the rate is steady: neither the
// slow phase nor the change is in the result.
func TestMeasureWindowWaitsForASteadyRate(t *testing.T) {
	// Paced by the clock, so a late wakeup does not lower the rate.
	pace := func(rateAt func(time.Duration) float64) Dial {
		return fakeResponder(t, ctSpeedAck, func(c net.Conn, _ []byte) {
			start, prev, due := time.Now(), time.Duration(0), 0.0
			for {
				time.Sleep(5 * time.Millisecond)
				now := time.Since(start)
				due += rateAt(now) * 1e6 / 8 * (now - prev).Seconds()
				prev = now
				n, err := c.Write(make([]byte, int(due)))
				if err != nil {
					return
				}
				due -= float64(n)
			}
		})
	}
	p := plan(0, 500, 1)
	p.SettleMS = 2500
	slowStart := pace(func(at time.Duration) float64 {
		if at < 900*time.Millisecond {
			return 20 + 60*at.Seconds()
		}
		return 200
	})
	begin := time.Now()
	r, err := MeasureWindow(context.Background(), slowStart, 'D', p, nil)
	if err != nil || !r.Complete || r.Mbps < 180 || r.Mbps > 220 {
		t.Errorf("slow start: %+v %v", r, err)
	}
	if took := time.Since(begin); took > 2900*time.Millisecond {
		t.Errorf("did not stop at a steady rate: %v", took)
	}
	// Never steady: the second half of the whole time, no longer than allowed.
	swinging := pace(func(at time.Duration) float64 {
		if at/(200*time.Millisecond)%2 == 0 {
			return 50
		}
		return 150
	})
	begin = time.Now()
	r, err = MeasureWindow(context.Background(), swinging, 'D', p, nil)
	if took := time.Since(begin); err != nil || !r.Complete || r.Mbps < 75 || r.Mbps > 125 || took < 3*time.Second || took > 4*time.Second {
		t.Errorf("swinging: %+v %v after %v", r, err, took)
	}
}

// A late sampler neither invents an empty bin nor a double one.
func TestWindowSpreadsADelayedSample(t *testing.T) {
	all := at(800, 800, 800, 800, 800, 800)
	late := []point{all[0], all[1], all[5], all[6]}
	for i, v := range binsOf(late, binWidth, 5) {
		if !near(v, 800) {
			t.Errorf("bin %d = %v, want 800", i, v)
		}
	}
	// Samples a little off the grid.
	off := []point{{}, {130 * time.Millisecond, 1300}, {210 * time.Millisecond, 2100}, {305 * time.Millisecond, 3050}}
	for i, v := range binsOf(off, 0, 3) {
		if !near(v, 0.08) {
			t.Errorf("off-grid bin %d = %v, want 0.08", i, v)
		}
	}
}

func TestStreamSearch(t *testing.T) {
	all := []int{4, 8, 16, 32}
	for _, c := range []struct {
		name  string
		rates []float64
		want  int
		tried int
	}{
		{"stops under 10%", []float64{1000, 1900, 2000, 9999}, 8, 3},
		{"exactly 10% continues", []float64{100, 110, 121, 121}, 16, 4},
		{"flat keeps the first", []float64{1900, 1900}, 4, 2},
		{"falling keeps the first", []float64{1900, 900}, 4, 2},
		{"keeps rising", []float64{1, 2, 4, 8}, 32, 4},
		{"zero tie", []float64{0, 0}, 4, 2},
		{"positive beats zero", []float64{0, 5, 5}, 8, 3},
	} {
		tried := 0
		n, err := searchStreams(all, func(int) (float64, error) { tried++; return c.rates[tried-1], nil })
		if err != nil || n != c.want || tried != c.tried {
			t.Errorf("%s: %d streams after %d tries, %v", c.name, n, tried, err)
		}
	}
	if n, err := searchStreams([]int{8}, func(int) (float64, error) { t.Error("searched a single count"); return 0, nil }); n != 8 || err != nil {
		t.Errorf("single count: %d %v", n, err)
	}
	broken := errors.New("refused")
	if _, err := searchStreams(all, func(int) (float64, error) { return 0, broken }); !errors.Is(err, broken) {
		t.Errorf("first candidate failed: %v", err)
	}
	// A responder that cannot take more streams ends the search.
	n, err := searchStreams(all, func(n int) (float64, error) {
		if n > 8 {
			return 0, broken
		}
		return float64(n), nil
	})
	if n != 8 || err != nil {
		t.Errorf("later candidate failed: %d %v", n, err)
	}
}

func TestFlightShareIsSplitAcrossStreams(t *testing.T) {
	for n := 1; n <= 32; n++ {
		s := flightShare(n)
		if s*uint64(n) > 64<<20 || s > ctUploadMax || s%ctSpeedBlock != 0 || s < ctUploadInitial {
			t.Errorf("%d streams: %d bytes each", n, s)
		}
	}
	if flightShare(32) != 2<<20 || flightShare(1) != 32<<20 {
		t.Errorf("shares: %d %d", flightShare(32), flightShare(1))
	}
	marked := make([]byte, ctSpeedBlock)
	copy(marked, ctSpeedWindowTag)
	if _, ok := trialStreams(marked); ok {
		t.Error("an unmarked request was read as a trial")
	}
	copy(marked[len(ctSpeedWindowTag):], ctTrialMarker)
	for n, want := range map[byte]bool{0: false, 1: true, 32: true, 33: false, 255: false} {
		marked[len(ctSpeedWindowTag)+len(ctTrialMarker)] = n
		if got, ok := trialStreams(marked); ok != want || ok && got != int(n) {
			t.Errorf("marker %d: %d %v", n, got, ok)
		}
	}
}

// Bytes the peer has not acknowledged never exceed the flight limit.
func TestWindowACKs(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close()
	const maxFlight = 8 * ctSpeedBlock
	var counted atomic.Uint64
	done := make(chan struct{})
	go func() {
		defer close(done)
		sendWithACKs(context.Background(), near, make([]byte, ctSpeedBlock), ctUploadInitial, maxFlight, func(n uint64) { counted.Add(n) })
	}()
	var got, acked uint64
	drain := func() {
		buf := make([]byte, ctSpeedBlock)
		for {
			_ = far.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, err := far.Read(buf)
			got += uint64(n)
			if err != nil {
				return
			}
		}
	}
	for range 6 {
		drain()
		if got-acked > maxFlight {
			t.Fatalf("%d bytes in flight, limit %d", got-acked, maxFlight)
		}
		acked = got
		var ack [8]byte
		binary.BigEndian.PutUint64(ack[:], acked)
		_ = far.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := far.Write(ack[:]); err != nil {
			t.Fatal(err)
		}
	}
	drain()
	if got-acked != maxFlight {
		t.Errorf("the flight never grew to its limit: %d", got-acked)
	}
	if counted.Load() != acked {
		t.Errorf("counted %d bytes, the peer confirmed %d", counted.Load(), acked)
	}
	far.Close()
	<-done
}

func plan(ramp, window int, streams ...int) control.SpeedPlan {
	p := control.SpeedPlan{RampMS: ramp, WindowMS: window, Streams: streams}
	if len(streams) > 1 {
		p.StageMS = 1000
	}
	return p
}

// No clamp at 1 Gbps: loopback carries far more in both directions.
func TestMeasureWindowReadsOverOneGbpsOnLoopback(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, dir := range []byte{'U', 'D'} {
		var live atomic.Int64
		// A loaded test machine can have one slow second; not three.
		var r WindowResult
		for range 3 {
			r, err = MeasureWindow(context.Background(), tcpDial(addr), dir, plan(200, 1000, 4), func(mbps float64) { live.Add(1) })
			if err != nil || r.Mbps > 1000 {
				break
			}
		}
		if err != nil {
			t.Fatalf("%c: %v", dir, err)
		}
		if !r.Complete || r.Mbps <= 1000 || r.PeakMbps <= 1000 || r.Streams != 4 || r.Bytes < 100<<20 {
			t.Errorf("%c: %+v", dir, r)
		}
		if live.Load() < 5 {
			t.Errorf("%c: %d live samples", dir, live.Load())
		}
		t.Logf("%c: %.0f Mbps sustained, %.0f peak", dir, r.Mbps, r.PeakMbps)
	}
}

// A thin path reads as thin: the sender's local buffers are not counted.
func TestMeasureWindowCountsOnlyConfirmedBytes(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	dial := func(ctx context.Context) (net.Conn, error) {
		c, err := tcpDial(addr)(ctx)
		if err != nil {
			return nil, err
		}
		return slowConn{Conn: c, perOp: 2 * time.Millisecond}, nil
	}
	for _, dir := range []byte{'U', 'D'} {
		// 4 KiB per 2 ms and stream is at most 16.4 Mbps.
		r, err := MeasureWindow(context.Background(), dial, dir, plan(300, 1000, 2), nil)
		if err != nil || r.Mbps <= 0 || r.Mbps > 40 {
			t.Errorf("%c: %+v %v", dir, r, err)
		}
	}
}

func TestMeasureWindowSearchesWithFreshConnections(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	var open, most, total atomic.Int64
	dial := func(ctx context.Context) (net.Conn, error) {
		c, err := tcpDial(addr)(ctx)
		if err != nil {
			return nil, err
		}
		total.Add(1)
		for n := open.Add(1); ; {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		return &countedConn{Conn: c, open: &open}, nil
	}
	r, err := MeasureWindow(context.Background(), dial, 'U', plan(0, 500, 1, 2), nil)
	if err != nil || !r.Complete {
		t.Fatalf("%+v %v", r, err)
	}
	if total.Load() != int64(3+r.Streams) || most.Load() > 2 || open.Load() != 0 {
		t.Errorf("%d dialed, %d at once, %d left open, %d chosen", total.Load(), most.Load(), open.Load(), r.Streams)
	}
}

type countedConn struct {
	net.Conn
	open *atomic.Int64
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() { c.open.Add(-1) })
	return c.Conn.Close()
}

func TestMeasureWindowRefusesABadPlanBeforeDialing(t *testing.T) {
	dial := func(context.Context) (net.Conn, error) { t.Error("dialed"); return nil, errors.New("no") }
	if _, err := MeasureWindow(context.Background(), dial, 'U', plan(0, 100, 8), nil); err == nil {
		t.Error("bad plan accepted")
	}
}

// fakeResponder accepts connections, reads the request and answers with reply;
// then serve gets the connection.
func fakeResponder(t *testing.T, reply string, serve func(net.Conn, []byte)) Dial {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				req := make([]byte, len(ctSpeedMagic)+1+ctSpeedBlock)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				if _, err := io.WriteString(c, reply); err != nil {
					return
				}
				if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
					return
				}
				serve(c, req[len(ctSpeedMagic)+1:])
			}()
		}
	}()
	return tcpDial(ln.Addr().String())
}

// The v2.10.0 responder ignores the marker, and an even older one streams
// without acknowledgements.
func TestMeasureWindowWithAnOldResponder(t *testing.T) {
	p := control.SpeedPlan{RampMS: 100, WindowMS: 500, StageMS: 1000, Streams: []int{4, 8}, LegacyResponder: true}
	windowed := fakeResponder(t, ctSpeedAckWindow, func(c net.Conn, block []byte) {
		sendWithACKs(context.Background(), c, block, ctUploadInitial, ctUploadMax, nil)
	})
	plain := fakeResponder(t, ctSpeedAck, func(c net.Conn, block []byte) {
		for {
			if _, err := c.Write(block); err != nil {
				return
			}
		}
	})
	for name, dial := range map[string]Dial{"windowed": windowed, "plain": plain} {
		r, err := MeasureWindow(context.Background(), dial, 'D', p.For('D', false), nil)
		if err != nil || !r.Complete || r.Mbps <= 0 || r.Streams != 2 {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
	up := fakeResponder(t, ctSpeedAck, func(c net.Conn, _ []byte) { receiveWithACKs(c, nil) })
	if r, err := MeasureWindow(context.Background(), up, 'U', p.For('U', false), nil); err != nil || !r.Complete || r.Mbps <= 0 {
		t.Errorf("upload: %+v %v", r, err)
	}
}

// Open streams that move nothing are a measurement of zero.
func TestMeasureWindowOpenButStalled(t *testing.T) {
	dial := fakeResponder(t, ctSpeedAck, func(c net.Conn, _ []byte) { _, _ = io.Copy(io.Discard, c) })
	r, err := MeasureWindow(context.Background(), dial, 'U', plan(0, 500, 3), nil)
	if !errors.Is(err, ErrNoData) || r.Complete || !reflect.DeepEqual(r, WindowResult{Streams: 3}) {
		t.Errorf("%+v %v", r, err)
	}
}

// A stream that ends early makes the result incomplete, not shorter.
func TestMeasureWindowLostStream(t *testing.T) {
	var n atomic.Int64
	dial := fakeResponder(t, ctSpeedAck, func(c net.Conn, block []byte) {
		if n.Add(1) == 1 {
			time.Sleep(200 * time.Millisecond)
			return
		}
		for {
			if _, err := c.Write(block); err != nil {
				return
			}
		}
	})
	start := time.Now()
	r, err := MeasureWindow(context.Background(), dial, 'D', plan(0, 600, 2), nil)
	if !errors.Is(err, ErrStreamLost) || r.Complete || r.Mbps <= 0 || time.Since(start) < 600*time.Millisecond {
		t.Errorf("one lost: %+v %v after %v", r, err, time.Since(start))
	}
	all := fakeResponder(t, ctSpeedAck, func(c net.Conn, block []byte) { _, _ = c.Write(block) })
	if r, err := MeasureWindow(context.Background(), all, 'D', plan(0, 5000, 2), nil); !errors.Is(err, ErrStreamLost) || r.Complete || r.Mbps != 0 {
		t.Errorf("all lost: %+v %v", r, err)
	}
}

// One failed handshake closes the batch, which is tried once more; a hung one
// ends within its budget.
func TestMeasureWindowHandshakeFailure(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	var n, open atomic.Int64
	refuse := func(times int64) Dial {
		n.Store(0)
		return func(ctx context.Context) (net.Conn, error) {
			if i := n.Add(1); i%4 == 3 && i/4 < times {
				return nil, errors.New("refused")
			}
			c, err := tcpDial(addr)(context.Background())
			if err != nil {
				return nil, err
			}
			open.Add(1)
			return &countedConn{Conn: c, open: &open}, nil
		}
	}
	if r, err := MeasureWindow(context.Background(), refuse(99), 'U', plan(0, 500, 4), nil); err == nil || r.Mbps != 0 || errors.Is(err, ErrNoData) || n.Load() != 8 {
		t.Errorf("fewer streams were used silently, or not one retry: %+v %v, %d dials", r, err, n.Load())
	}
	if r, err := MeasureWindow(context.Background(), refuse(1), 'U', plan(0, 500, 4), nil); err != nil || !r.Complete || r.Streams != 4 {
		t.Errorf("one refused stream was not retried: %+v %v", r, err)
	}
	if open.Load() != 0 {
		t.Errorf("%d connections left open", open.Load())
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0") // accepts in the kernel, never answers
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	start := time.Now()
	if _, err := MeasureWindow(context.Background(), tcpDial(ln.Addr().String()), 'U', plan(0, 500, 2), nil); err == nil {
		t.Error("a silent responder passed")
	}
	if d := time.Since(start); d > 2*batchHandshake+2*time.Second {
		t.Errorf("handshake took %v", d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err := MeasureWindow(ctx, tcpDial(ln.Addr().String()), 'U', plan(0, 500, 2), nil); err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("canceled handshake: %v after %v", err, time.Since(start))
	}
}

// The peak is what the best second really carried, even where trimming the
// stalls lifts the sustained rate above it.
func TestPeakIsTheRealBestSecond(t *testing.T) {
	var bins []float64
	for range 20 {
		bins = append(bins, 0)
		for range 9 {
			bins = append(bins, 1000)
		}
	}
	if r := resultOf(bins, 1, 8); !near(r.Mbps, 1000) || !near(r.PeakMbps, 900) {
		t.Errorf("sustained %v, peak %v, want 1000 and 900", r.Mbps, r.PeakMbps)
	}
}

func TestMeasureWindowStopsWhenCanceled(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	r, err := MeasureWindow(ctx, tcpDial(addr), 'D', plan(0, 10000, 2), nil)
	if err == nil || errors.Is(err, ErrNoData) || r != (WindowResult{}) {
		t.Errorf("canceled: %+v %v", r, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("ran %v after cancel", d)
	}
}
