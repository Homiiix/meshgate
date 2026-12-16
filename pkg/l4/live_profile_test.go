package l4

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProfileCellMovesWorkerTargets(t *testing.T) {
	cell := NewProfileCell("eco")
	cfg := Config{Role: "kharej", Transport: "tcp", Port: 20001, RemoteIP: "127.0.0.1", Token: testToken, LiveProfile: cell}
	if err := cfg.check(); err != nil {
		t.Fatal(err)
	}
	if cfg.targetPool() != 12 || cfg.targetConns() != 4 || cfg.tuning().smuxRecvBuf != 32<<20 {
		t.Fatalf("eco targets: pool=%d conns=%d", cfg.targetPool(), cfg.targetConns())
	}
	cell.Set("hyper")
	if cfg.targetPool() != 48 || cfg.targetConns() != 16 || cfg.tuning().smuxRecvBuf != 128<<20 {
		t.Fatalf("hyper targets: pool=%d conns=%d", cfg.targetPool(), cfg.targetConns())
	}
	if current := cfg.currentProfile(); current != "hyper" {
		t.Fatalf("currentProfile = %q, want hyper", current)
	}
	// A DPI-KCP transport counts its dial sockets separately.
	pck := Config{Role: "kharej", Transport: "pck", Port: 20002, RemoteIP: "127.0.0.1", Token: testToken, LiveProfile: cell}
	if err := pck.check(); err != nil {
		t.Fatal(err)
	}
	if pck.targetConns() != 8 {
		t.Fatalf("pck hyper conns = %d, want 8", pck.targetConns())
	}
	// Explicit Pool/Conns stay pinned across tier changes.
	pinned := Config{Role: "kharej", Transport: "tcp", Port: 20003, RemoteIP: "127.0.0.1", Token: testToken, Pool: 7, Conns: 2, LiveProfile: cell}
	if err := pinned.check(); err != nil {
		t.Fatal(err)
	}
	cell.Set("eco")
	if pinned.targetPool() != 7 || pinned.targetConns() != 2 {
		t.Fatalf("pinned targets moved: pool=%d conns=%d", pinned.targetPool(), pinned.targetConns())
	}
	// An invalid tier never replaces the stored one.
	cell.Set("bogus")
	if cell.Get() != "eco" {
		t.Fatalf("invalid tier stored: %q", cell.Get())
	}
}

// A live tier change must resize the dialing side's carrier workers and keep
// existing forwarded connections up: no restart, no dropped stream.
func TestLiveProfileSwitchScalesCarrierWithoutRestart(t *testing.T) {
	for _, tc := range []struct {
		transport string
		scaledTo  string
	}{
		{transport: "tcpmux", scaledTo: "[hyper] scaling to 16 connection(s)"},
		{transport: "tcp", scaledTo: "[hyper] scaling to 48 connection(s)"},
	} {
		t.Run(tc.transport, func(t *testing.T) {
			target := services(t)
			tunPort, fwd := freePort(t), freePort(t)
			for fwd == tunPort {
				fwd = freePort(t)
			}
			var mu sync.Mutex
			var kharejLog []string
			logf := func(format string, args ...any) {
				mu.Lock()
				kharejLog = append(kharejLog, fmt.Sprintf(format, args...))
				mu.Unlock()
			}
			cell := NewProfileCell("eco")
			iran := Config{Role: "iran", Transport: tc.transport, Port: tunPort, Token: testToken,
				Forwards: []Forward{{Listen: fwd, Target: target}}, Logf: t.Logf}
			kharej := Config{Role: "kharej", Transport: tc.transport, Port: tunPort, RemoteIP: "127.0.0.1",
				Token: testToken, Logf: logf, LiveProfile: cell}
			ctx, cancel := context.WithCancel(context.Background())
			ready := make(chan struct{})
			iran.Logf = func(format string, args ...any) {
				t.Logf(format, args...)
				if strings.Contains(format, "listening on") {
					close(ready)
				}
			}
			st := &Stats{}
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				if err := Run(ctx, iran, st); err != nil {
					t.Errorf("Iran engine: %v", err)
				}
			}()
			select {
			case <-ready:
			case <-serverDone:
				t.Fatal("Iran engine stopped before binding its forwarded ports")
			case <-time.After(15 * time.Second):
				t.Fatal("Iran engine did not bind its forwarded ports")
			}
			clientDone := make(chan struct{})
			go func() { defer close(clientDone); _ = Run(ctx, kharej, nil) }()
			t.Cleanup(func() { cancel(); <-serverDone; <-clientDone })

			deadline := time.Now().Add(15 * time.Second)
			for st.Links.Load() == 0 {
				if time.Now().After(deadline) {
					t.Fatal("no carrier became available")
				}
				time.Sleep(20 * time.Millisecond)
			}
			roundTrip(t, fwd, 64<<10, false)

			cell.Set("hyper")
			scaled := false
			deadline = time.Now().Add(10 * time.Second)
			for !scaled && time.Now().Before(deadline) {
				mu.Lock()
				for _, l := range kharejLog {
					if strings.Contains(l, tc.scaledTo) {
						scaled = true
					}
				}
				mu.Unlock()
				if !scaled {
					time.Sleep(20 * time.Millisecond)
				}
			}
			if !scaled {
				mu.Lock()
				t.Fatalf("no scale-up log containing %q in %q", tc.scaledTo, kharejLog)
				mu.Unlock()
			}
			roundTrip(t, fwd, 64<<10, false)
		})
	}
}
