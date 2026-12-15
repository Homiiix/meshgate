package l4

import (
	"context"
	"encoding/binary"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/speedtest"
)

// The hub's speed test reaches the Kharej responder (agent, 127.0.0.1) through
// the Iran engine's local socket: a 2-byte port, then a kindTCP stream. It
// must carry a sustained bulk transfer on every L4 transport, UDP ones too.
func TestSpeedTestThroughLocalSocket(t *testing.T) {
	for _, tr := range []string{"tcp", "tcpmux", "wssmux", "udp", "udpmux", "game-kcp"} {
		t.Run(tr, func(t *testing.T) {
			addr, stop, err := speedtest.StartServer("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			_, p, _ := net.SplitHostPort(addr)
			port, _ := strconv.Atoi(p)
			sock := speedTunnel(t, tr)
			dial := func(ctx context.Context) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, "unix", sock)
				if err != nil {
					return nil, err
				}
				var hdr [2]byte
				binary.BigEndian.PutUint16(hdr[:], uint16(port))
				if _, err := c.Write(hdr[:]); err != nil {
					c.Close()
					return nil, err
				}
				return c, nil
			}
			for _, dir := range []byte{'U', 'D'} {
				r, err := speedtest.MeasureBytes(context.Background(), dial, dir, 16<<20, 4, 20*time.Second)
				if err != nil || !r.Complete {
					t.Fatalf("%c: %+v %v", dir, r, err)
				}
				t.Logf("%s %c: %.0f Mbps", tr, dir, r.Mbps)
			}
		})
	}
}

// speedTunnel starts both ends with the Iran engine's local socket and
// returns the socket path once the Kharej end has connected.
func speedTunnel(t *testing.T, transport string) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "tg.sock")
	tunPort, fwd := freePort(t), freePort(t)
	iran := Config{Role: "iran", Transport: transport, Port: tunPort, Token: testToken,
		Forwards: []Forward{{Listen: fwd, Target: fwd}}, LocalSocket: sock}
	kharej := Config{Role: "kharej", Transport: transport, Port: tunPort, RemoteIP: "127.0.0.1",
		Token: testToken, Pool: 4, Conns: 2, Logf: t.Logf}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan struct{}, 2)
	iran.Logf = func(format string, args ...any) {
		t.Logf(format, args...)
		if strings.Contains(format, "listening on") {
			select {
			case <-ready:
			default:
				close(ready)
			}
		}
	}
	st := &Stats{}
	go func() { defer func() { done <- struct{}{} }(); _ = Run(ctx, iran, st) }()
	select {
	case <-ready:
	case <-time.After(15 * time.Second):
		t.Fatal("Iran engine did not start")
	}
	go func() { defer func() { done <- struct{}{} }(); _ = Run(ctx, kharej, nil) }()
	t.Cleanup(func() { cancel(); <-done; <-done })
	deadline := time.Now().Add(15 * time.Second)
	for st.Links.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if st.Links.Load() == 0 {
		t.Fatal("Kharej end never connected")
	}
	return sock
}
