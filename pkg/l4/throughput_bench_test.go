package l4

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// benchTunnel starts an Iran/Kharej pair and a sink backend, returning the
// Iran-side forwarded port and a helper that pushes size bytes to the backend
// and waits for its acknowledgement.
func benchTunnel(b *testing.B, transport, profile string) (int, func(int64)) {
	b.Helper()
	tunPort, fwd := freePortB(b), freePortB(b)
	for fwd == tunPort {
		fwd = freePortB(b)
	}
	// The backend reads an 8-byte length, drains that many bytes and acks.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var hdr [8]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint64(hdr[:]))); err != nil {
					return
				}
				_, _ = c.Write([]byte{1})
			}()
		}
	}()
	target := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	b.Cleanup(cancel)
	iran := Config{Role: "iran", Transport: transport, Port: tunPort, Token: testToken,
		Forwards: []Forward{{Listen: fwd, Target: target}}, Profile: profile, Logf: b.Logf}
	kharej := Config{Role: "kharej", Transport: transport, Port: tunPort, RemoteIP: "127.0.0.1",
		Token: testToken, Profile: profile, Pool: 4, Conns: 2, Logf: b.Logf}
	ready := make(chan struct{})
	iran.Logf = func(format string, args ...any) {
		if strings.Contains(format, "listening on") {
			close(ready)
		}
	}
	st := &Stats{}
	go func() { _ = Run(ctx, iran, st) }()
	select {
	case <-ready:
	case <-time.After(15 * time.Second):
		b.Fatal("Iran engine did not bind its forwarded ports")
	}
	go func() { _ = Run(ctx, kharej, nil) }()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(20 * time.Second)
	for st.Links.Load() == 0 {
		select {
		case <-tick.C:
		case <-deadline:
			b.Fatal("no authenticated carrier became available")
		}
	}
	buf := make([]byte, 64<<10)
	send := func(size int64) {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fwd)), 5*time.Second)
		if err != nil {
			b.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
		var hdr [8]byte
		binary.BigEndian.PutUint64(hdr[:], uint64(size))
		if _, err := c.Write(hdr[:]); err != nil {
			b.Fatalf("write: %v", err)
		}
		for written := int64(0); written < size; {
			n := int64(len(buf))
			if size-written < n {
				n = size - written
			}
			m, err := c.Write(buf[:n])
			if err != nil {
				b.Fatalf("write: %v", err)
			}
			written += int64(m)
		}
		// Wait for the backend's ack so the timing covers the whole path.
		var ack [1]byte
		if _, err := io.ReadFull(c, ack[:]); err != nil {
			b.Fatalf("ack: %v", err)
		}
	}
	return fwd, send
}

func freePortB(b *testing.B) int {
	b.Helper()
	for i := 0; i < 200; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		return port
	}
	b.Fatal("no free port")
	return 0
}

// BenchmarkTunnelUpload measures one-directional TCP upload through the
// in-process tunnel on loopback: the forwarding engine CPU cost per byte.
func BenchmarkTunnelUpload(b *testing.B) {
	for _, tr := range []string{"tcp", "tcpmux", "wsmux", "wssmux"} {
		b.Run(tr, func(b *testing.B) {
			_, send := benchTunnel(b, tr, "turbo")
			const chunk = 8 << 20
			b.SetBytes(chunk)
			b.ReportAllocs()
			for b.Loop() {
				send(chunk)
			}
		})
	}
}
