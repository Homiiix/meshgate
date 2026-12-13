package group

import (
	"net"
	"testing"
	"time"
)

// deadChain accepts and immediately closes, which is exactly what a member whose
// Kharej peer is gone looks like: the local listener is fine, nothing traverses.
func deadChain(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				close(stop)
				return
			}
			_ = c.Close()
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close(); <-stop }
}

// TestDeadChainIsDemotedByTraffic is the regression test for the worst bug the
// review found: health was reported as soon as the dial succeeded, so a member
// that accepted and closed every session looked healthy forever. Under real
// traffic those fake successes also erased the probe's failures, which meant a
// busy group could never fail over.
func TestDeadChainIsDemotedByTraffic(t *testing.T) {
	dead, stop := deadChain(t)
	defer stop()

	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members: []Member{{Name: "dead", Addr: dead}},
		Health:  Options{FailThreshold: 2, RecoverThreshold: 1, Cooldown: -1},
	})

	for i := 0; i < 2; i++ {
		c, err := net.DialTimeout("tcp", r.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte("hello"))
		_, _ = c.Read(make([]byte, 8)) // the dead chain sends nothing
		_ = c.Close()
	}

	// Health is reported when the relay ends, in the serving goroutine, so wait
	// for it rather than racing the client's Close.
	waitFor(t, 3*time.Second, "dead member to be demoted", func() bool {
		return r.bal.Healthy() == 0
	})
}

// TestSessionThatReturnsBytesKeepsTheMemberHealthy pins the other half: real
// traffic must not be mistaken for failure.
func TestSessionThatReturnsBytesKeepsTheMemberHealthy(t *testing.T) {
	live, stop := echoServer(t)
	defer stop()

	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members: []Member{{Name: "live", Addr: live}},
		Health:  Options{FailThreshold: 1, RecoverThreshold: 1, Cooldown: -1},
	})
	for i := 0; i < 3; i++ {
		if err := roundTrip(t, r.Addr().String(), "ok"); err != nil {
			t.Fatalf("round trip %d: %v", i, err)
		}
	}
	if r.bal.Healthy() != 1 {
		t.Fatalf("healthy member demoted: %+v", r.bal.Status()[0])
	}
}

// TestFirstMemberClosingFailsOverOnTheNextConnection pins the honest contract: a
// connection that lands on a location which accepts and dies is lost (replaying
// the client's bytes elsewhere would corrupt a TLS handshake), but that failure
// demotes it, so the next connection lands on a healthy location.
func TestFirstMemberClosingFailsOverOnTheNextConnection(t *testing.T) {
	dead, stopDead := deadChain(t)
	defer stopDead()
	live, stopLive := echoServer(t)
	defer stopLive()

	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members: []Member{{Name: "dead", Addr: dead}, {Name: "live", Addr: live}},
		Health:  Options{FailThreshold: 2, RecoverThreshold: 1, Cooldown: -1},
	})

	// Two connections go to the preferred (dead) member and are lost.
	for i := 0; i < 2; i++ {
		_ = roundTrip(t, r.Addr().String(), "lost")
	}

	waitFor(t, 3*time.Second, "dead member to be demoted", func() bool {
		return r.bal.Healthy() == 1
	})
	if err := roundTrip(t, r.Addr().String(), "through"); err != nil {
		t.Fatalf("after failover the live member was not used: %v", err)
	}
}

// TestAllMembersDemotedStillServes covers fail-closed: with no active probe to
// rediscover a repaired location, the data path must try anyway.
func TestAllMembersDemotedStillServes(t *testing.T) {
	live, stop := echoServer(t)
	defer stop()

	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members: []Member{{Name: "live", Addr: live}},
		Health:  Options{FailThreshold: 1, RecoverThreshold: 3, Cooldown: -1},
	})
	// Force it down without any probe running.
	r.bal.Report("live", false, "forced", time.Now())
	if r.bal.Healthy() != 0 {
		t.Fatal("member not demoted for the test")
	}

	if err := roundTrip(t, r.Addr().String(), "recovered"); err != nil {
		t.Fatalf("a demoted-but-working member was not tried: %v", err)
	}
}
