package tunnel

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/catalog"
)

func stubPing(t *testing.T, f func(args string) (string, error)) {
	t.Helper()
	old := runPing
	runPing = func(_ context.Context, args ...string) (string, error) { return f(strings.Join(args, " ")) }
	t.Cleanup(func() { runPing = old })
}

func TestTrialPingMeasuresOnTheTunnelItself(t *testing.T) {
	tc := catalog.TunnelConfig{Name: "tr-1", Method: "gre", TunRemote4: "10.77.1.2"}
	stubPing(t, func(args string) (string, error) {
		if !strings.Contains(args, "-I "+Dev("tr-1")) || !strings.Contains(args, "-c 4") || !strings.HasSuffix(args, "10.77.1.2") {
			t.Errorf("ping %s", args)
		}
		return `64 bytes from 10.77.1.2: icmp_seq=1 ttl=64 time=10.0 ms
64 bytes from 10.77.1.2: icmp_seq=2 ttl=64 time=14.0 ms
64 bytes from 10.77.1.2: icmp_seq=4 ttl=64 time=12.0 ms

4 packets transmitted, 3 received, 25% packet loss, time 600ms
rtt min/avg/max/mdev = 10.000/12.000/14.000/1.633 ms`, nil
	})
	p := TrialPing(context.Background(), tc, 4)
	// Jitter is the mean step between answers, not ping's mdev.
	if !p.OK || p.RTTMs != 12 || p.JitterMs != 3 || p.LossPct != 25 || p.Samples != 3 {
		t.Fatalf("%+v", p)
	}

	stubPing(t, func(string) (string, error) {
		return "1 packets transmitted, 0 received, 100% packet loss, time 0ms", errors.New("exit status 1")
	})
	if p := TrialPing(context.Background(), tc, 1); p.OK || p.LossPct != 100 || p.Samples != 0 {
		t.Fatalf("silent peer: %+v", p)
	}
	tc.TunRemote4 = ""
	if p := TrialPing(context.Background(), tc, 1); p.OK {
		t.Fatalf("no tunnel address: %+v", p)
	}
}

func TestTrialPingLayer4NeedsAVerifiedPeer(t *testing.T) {
	old := L4Dir
	L4Dir = t.TempDir()
	t.Cleanup(func() { L4Dir = old })
	tc := catalog.TunnelConfig{Name: "tr-2", Role: "iran", Method: "tcp", RemoteIP: "203.0.113.9"}
	dir := filepath.Join(L4Dir, Dev(tc.Name))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "probe.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	replies := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, <-replies)
			c.Close()
		}
	}()
	for _, r := range []string{`{"ok":true,"rtt_ms":6,"peer_verified":true}`, `{"ok":false}`, `{"ok":true,"rtt_ms":10,"peer_verified":true}`} {
		replies <- r
	}
	p := TrialPing(context.Background(), tc, 3)
	if !p.OK || p.RTTMs != 8 || p.JitterMs != 4 || math.Abs(p.LossPct-100.0/3) > 0.01 || p.Samples != 2 || p.Probe != "l4-stream" {
		t.Fatalf("%+v", p)
	}
	replies <- `{"ok":true,"rtt_ms":6}`
	if p := TrialPing(context.Background(), tc, 1); p.OK {
		t.Fatalf("an unverified peer passed: %+v", p)
	}
	// A passive end can know its peer is there without a round trip.
	replies <- `{"ok":false,"peer_verified":true}`
	if p := TrialPing(context.Background(), tc, 1); !p.OK || p.Samples != 0 || p.LossPct != 0 {
		t.Fatalf("verified without a sample: %+v", p)
	}
	// Canceled while the engine is silent.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if p := TrialPing(ctx, tc, 3); p.OK || time.Since(start) > time.Second {
		t.Fatalf("%+v after %v", p, time.Since(start))
	}
	replies <- ""
}
