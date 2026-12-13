package group

import (
	"sync/atomic"
	"testing"
	"time"
)

// TestLinkProbeDemotesWithoutWaitingForTheTimeout is the case the connect probe
// cannot see: the member's local listener is fine, but no Kharej peer is
// connected, so nothing can cross it. LinkProbe answers immediately instead of
// making the group wait out a probe timeout.
func TestLinkProbeDemotesWithoutWaitingForTheTimeout(t *testing.T) {
	a, stopA := echoServer(t)
	b, stopB := echoServer(t)
	defer stopA()
	defer stopB()

	var linksA atomic.Bool
	linksA.Store(true)
	var probes int64

	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members:      []Member{{Name: "a", Addr: a}, {Name: "b", Addr: b}},
		ProbeEvery:   50 * time.Millisecond,
		ProbeTimeout: 2 * time.Second,
		LinkProbe: func(name string) (bool, string) {
			atomic.AddInt64(&probes, 1)
			if name == "a" && !linksA.Load() {
				return false, "no authenticated peer"
			}
			return true, ""
		},
	})

	// Both members start healthy and a is preferred.
	if r.bal.Healthy() != 2 {
		t.Fatalf("healthy = %d, want 2", r.bal.Healthy())
	}

	// The Kharej peer for a drops while its listener keeps accepting.
	linksA.Store(false)

	deadline := time.Now().Add(4 * time.Second)
	for {
		st := r.bal.Status()
		if !st[0].Up && st[0].LastErr == "no authenticated peer" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("link probe did not demote a: %+v", st[0])
		}
		time.Sleep(25 * time.Millisecond)
	}
	if atomic.LoadInt64(&probes) == 0 {
		t.Fatal("LinkProbe was never called")
	}
	// Traffic keeps flowing through the surviving location.
	if err := roundTrip(t, r.Addr().String(), "through-b"); err != nil {
		t.Fatalf("after link-probe demotion: %v", err)
	}
}

// TestLinkProbeUpStillFailsWhenTheTargetIsDead proves the two signals are
// independent: a connected carrier does not excuse a dead target service, which
// is exactly the "server is up, Xray crashed" case.
func TestLinkProbeUpStillFailsWhenTheTargetIsDead(t *testing.T) {
	a, stopA := echoServer(t)
	defer stopA()

	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members:      []Member{{Name: "a", Addr: a}},
		ProbeEvery:   50 * time.Millisecond,
		ProbeTimeout: 300 * time.Millisecond,
		LinkProbe:    func(string) (bool, string) { return true, "" },
	})
	if r.bal.Healthy() != 1 {
		t.Fatalf("healthy = %d, want 1", r.bal.Healthy())
	}

	// Carrier still "connected", but the backend behind it stopped answering:
	// the member now hangs up the probe instead of holding it open.
	stopA()

	deadline := time.Now().Add(4 * time.Second)
	for {
		if r.bal.Healthy() == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("dead target kept the member healthy: %+v", r.bal.Status()[0])
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// TestLinkProbeRecoveryBringsTheMemberBack proves a repaired location rejoins
// without operator action, which is what sustained redundancy requires.
func TestLinkProbeRecoveryBringsTheMemberBack(t *testing.T) {
	a, stopA := echoServer(t)
	defer stopA()

	var up atomic.Bool
	up.Store(false)

	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members:      []Member{{Name: "a", Addr: a}},
		ProbeEvery:   20 * time.Millisecond,
		ProbeTimeout: 200 * time.Millisecond,
		Health:       Options{FailThreshold: 1, RecoverThreshold: 1, Cooldown: 50 * time.Millisecond},
		LinkProbe: func(string) (bool, string) {
			if up.Load() {
				return true, ""
			}
			return false, "no authenticated peer"
		},
	})

	deadline := time.Now().Add(3 * time.Second)
	for r.bal.Healthy() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("member never demoted")
		}
		time.Sleep(10 * time.Millisecond)
	}

	up.Store(true)
	deadline = time.Now().Add(5 * time.Second)
	for r.bal.Healthy() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("member never recovered: %+v", r.bal.Status()[0])
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := roundTrip(t, r.Addr().String(), "back"); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
}

// TestLinkProbeNilFallsBackToConnectProbe keeps the package usable without the
// tunnel layer, as the tests and the standalone runner do.
func TestLinkProbeNilFallsBackToConnectProbe(t *testing.T) {
	a, stopA := echoServer(t)
	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members:      []Member{{Name: "a", Addr: a}},
		ProbeEvery:   20 * time.Millisecond,
		ProbeTimeout: 200 * time.Millisecond,
	})
	if r.bal.Healthy() != 1 {
		t.Fatalf("healthy = %d, want 1", r.bal.Healthy())
	}
	stopA()
	deadline := time.Now().Add(3 * time.Second)
	for r.bal.Healthy() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("connect probe stopped working when LinkProbe was nil")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestLinkProbeIsNotCalledFromTheAcceptPath pins the design: the peer-link check
// belongs to the probe loop, not to every user connection, so a burst of clients
// cannot stampede the tunnel state.
func TestLinkProbeIsNotCalledFromTheAcceptPath(t *testing.T) {
	a, stopA := echoServer(t)
	defer stopA()

	var calls int64
	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members: []Member{{Name: "a", Addr: a}},
		LinkProbe: func(string) (bool, string) {
			atomic.AddInt64(&calls, 1)
			return true, ""
		},
	})
	// Start seeds each member's initial state from LinkProbe once; after that,
	// traffic must not touch it.
	baseline := atomic.LoadInt64(&calls)
	for i := 0; i < 5; i++ {
		if err := roundTrip(t, r.Addr().String(), "x"); err != nil {
			t.Fatalf("round trip %d: %v", i, err)
		}
	}
	if n := atomic.LoadInt64(&calls); n != baseline {
		t.Fatalf("LinkProbe ran %d times on the accept path", n-baseline)
	}
}
