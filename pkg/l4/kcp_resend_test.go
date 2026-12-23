package l4

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

// delayedConn holds every packet back for the current delay, loses none, and
// counts the KCP data segments that were sent before.
type delayedConn struct {
	net.PacketConn
	delay, again *atomic.Int64

	mu   sync.Mutex
	sent map[uint32]bool
}

func (d *delayedConn) WriteTo(b []byte, to net.Addr) (int, error) {
	b = append([]byte(nil), b...)
	const header, push = 24, 81
	d.mu.Lock()
	for rest := b; len(rest) >= header; {
		sn, size := binary.LittleEndian.Uint32(rest[12:]), binary.LittleEndian.Uint32(rest[20:])
		if rest[4] == push {
			if d.sent[sn] {
				d.again.Add(1)
			}
			d.sent[sn] = true
		}
		rest = rest[min(len(rest), header+int(size)):]
	}
	d.mu.Unlock()
	time.AfterFunc(time.Duration(d.delay.Load()), func() { _, _ = d.PacketConn.WriteTo(b, to) })
	return len(b), nil
}

// A queue that fills up delays packets by some 10 ms. The udp transport must
// not take that for loss and send everything again.
func TestUDPDoesNotResendDelayedPackets(t *testing.T) {
	var delay, again atomic.Int64
	listen := func() net.PacketConn {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		return &delayedConn{PacketConn: pc, delay: &delay, again: &again, sent: map[uint32]bool{}}
	}
	server := listen()
	ln, err := kcp.ServeConn(nil, 0, 0, server)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tuned := func(s *kcp.UDPSession) *kcpConn {
		tuneKCP(s, kcpUDPMTU, kcpPooledWindow, kcpFastInterval, false)
		return newKCPConn(s)
	}
	go func() {
		if s, err := ln.AcceptKCP(); err == nil {
			c := tuned(s)
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()
	s, err := kcp.NewConn2(server.LocalAddr(), nil, 0, 0, listen())
	if err != nil {
		t.Fatal(err)
	}
	c := tuned(s)
	defer c.Close()
	echo := func() {
		t.Helper()
		b := make([]byte, 64)
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
	}
	for range 60 { // learn a short round trip
		echo()
	}
	before := again.Load()
	delay.Store(int64(25 * time.Millisecond))
	for range 5 {
		echo()
	}
	if n := again.Load() - before; n != 0 {
		t.Errorf("%d segments sent again although none was lost", n)
	}
}
