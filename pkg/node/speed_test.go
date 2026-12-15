package node

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/speedtest"
)

// Add-on tunnels: the Kharej probe responder on the forwarded target also
// answers the speed test, and the keyed probe keeps working next to it.
func TestAddonSpeedThroughTheProbeResponder(t *testing.T) {
	listen, target := freePort(t), freePort(t)
	k, i := pair(listen, target)
	if d, ok, err := kharejEcho(k); err != nil || !ok {
		t.Fatalf("responder: %q %v %v", d, ok, err)
	}
	tcpForwarder(t, listen, target, false)
	dial, err := addonSpeedDial(i)
	if err != nil {
		t.Fatal(err)
	}
	res := measureSpeed(context.Background(), dial, 8<<20, 10*time.Second)
	if !res.Complete || res.UpMbps <= 0 || res.DownMbps <= 0 || res.UpBytes < 8<<20 || res.DownBytes < 8<<20 || res.Detail != "" {
		t.Fatalf("speed through the add-on responder: %+v", res)
	}
	if _, loss, d, ok := iranProbe(context.Background(), i); !ok || loss != 0 {
		t.Fatalf("probe after a speed test: ok=%v loss=%v %q", ok, loss, d)
	}
}

// An agent binds a new tunnel's IP within a few seconds (tunlisten refresh):
// a test that starts right after the tunnel comes up waits for it.
func TestSpeedWaitsForTheResponderToListen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	go func() {
		time.Sleep(1200 * time.Millisecond) // the agent's next refresh
		_, _, _ = speedtest.StartServer(addr)
	}()
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	if err := waitDialable(context.Background(), dial, 5*time.Second); err != nil {
		t.Fatalf("responder never reachable: %v", err)
	}
	res := measureSpeed(context.Background(), dial, 4<<20, 10*time.Second)
	if !res.Complete || res.Detail != "" {
		t.Fatalf("after waiting: %+v", res)
	}
	start := time.Now()
	if err := waitDialable(context.Background(), func(context.Context) (net.Conn, error) { return nil, errors.New("refused") }, 700*time.Millisecond); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("unreachable responder: err=%v after %v", err, time.Since(start))
	}
}

// An older Kharej responder answers a speed request with a probe reply: say
// the server needs an update rather than "handshake mismatch".
func TestSpeedReportsWhatEachDirectionCouldNotDo(t *testing.T) {
	orig := speedMeasure
	t.Cleanup(func() { speedMeasure = orig })
	speedMeasure = func(_ context.Context, _ speedtest.Dial, dir byte, total int64, _ int, _ time.Duration) (speedtest.Transfer, error) {
		if dir == 'U' {
			return speedtest.Transfer{Mbps: 120, Bytes: total / 3}, nil // too slow to finish in time
		}
		return speedtest.Transfer{}, errors.New("speed handshake mismatch")
	}
	res := measureSpeed(context.Background(), nil, 100<<20, time.Second)
	if res.Complete || !res.Measured || res.UpMbps != 120 || res.DownMbps != 0 {
		t.Fatalf("result: %+v", res)
	}
	if !strings.Contains(res.Detail, "download: the Kharej server's MeshGate does not answer speed tests") {
		t.Fatalf("detail: %q", res.Detail)
	}
	// Streams that open but move nothing: measured, at 0.
	speedMeasure = func(context.Context, speedtest.Dial, byte, int64, int, time.Duration) (speedtest.Transfer, error) {
		return speedtest.Transfer{}, fmt.Errorf("%w within 8s", speedtest.ErrNoData)
	}
	if res := measureSpeed(context.Background(), nil, 1<<20, time.Second); !res.Measured || res.UpMbps != 0 {
		t.Fatalf("nothing moved: %+v", res)
	}
	// Streams that cannot open: not measured.
	speedMeasure = func(context.Context, speedtest.Dial, byte, int64, int, time.Duration) (speedtest.Transfer, error) {
		return speedtest.Transfer{}, errors.New("could not open a speed test stream: refused")
	}
	if res := measureSpeed(context.Background(), nil, 1<<20, time.Second); res.Measured {
		t.Fatalf("unreachable counted as measured: %+v", res)
	}
}
