package speedtest

import (
	"context"
	"net"
	"testing"
	"time"
)

func tcpDial(addr string) Dial {
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", addr)
	}
}

func TestMeasureBytesMovesTheRequestedAmountBothWays(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	const total = 24 << 20
	for _, dir := range []byte{'U', 'D'} {
		tr, err := MeasureBytes(context.Background(), tcpDial(addr), dir, total, 4, 20*time.Second)
		if err != nil {
			t.Fatalf("%c: %v", dir, err)
		}
		if !tr.Complete || tr.Bytes < total || tr.Mbps <= 0 || tr.Seconds <= 0 {
			t.Fatalf("%c: %+v", dir, tr)
		}
	}
}

// slowConn caps what a client reads or writes, like a thin tunnel.
type slowConn struct {
	net.Conn
	perOp time.Duration
}

func (c slowConn) Read(b []byte) (int, error) {
	time.Sleep(c.perOp)
	return c.Conn.Read(b[:min(len(b), 4<<10)])
}

func (c slowConn) Write(b []byte) (int, error) {
	n := 0
	for n < len(b) {
		time.Sleep(c.perOp)
		m, err := c.Conn.Write(b[n:min(len(b), n+4<<10)])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// A tunnel too thin to move everything in time reports what it managed,
// marked incomplete, instead of failing or running on.
func TestMeasureBytesStopsAtTheLimitOnASlowPath(t *testing.T) {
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
		start := time.Now()
		tr, err := MeasureBytes(context.Background(), dial, dir, 1<<30, 2, 1500*time.Millisecond)
		if err != nil {
			t.Fatalf("%c: %v", dir, err)
		}
		if tr.Complete || tr.Bytes <= 0 || tr.Mbps <= 0 || tr.Mbps > 100 {
			t.Fatalf("%c: %+v", dir, tr)
		}
		if took := time.Since(start); took > 6*time.Second {
			t.Fatalf("%c: ran %v past its limit", dir, took)
		}
	}
}

func TestMeasureBytesReportsAnUnreachableResponder(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if _, err := MeasureBytes(context.Background(), tcpDial(addr), 'U', 1<<20, 2, time.Second); err == nil {
		t.Fatal("no error for a closed port")
	}
}
