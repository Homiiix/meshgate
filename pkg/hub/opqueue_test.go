package hub_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// slowOpExec takes a while for every removal and for creating one tunnel.
type slowOpExec struct {
	*fakeExec
	remove time.Duration
	create map[string]time.Duration
}

func (s *slowOpExec) Remove(name string) error {
	time.Sleep(s.remove)
	return s.fakeExec.Remove(name)
}

func (s *slowOpExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	time.Sleep(s.create[tc.Name])
	return s.fakeExec.Create(tc)
}

// A server runs changes one at a time. The time an operation waits for its
// turn must not count against it: with a 1 s limit, five removals of 0.4 s
// each all succeed.
func TestQueuedOperationsDoNotTimeOutWhileWaiting(t *testing.T) {
	r := rigWith(t, hub.Options{OpTimeout: time.Second})
	id := r.join("tehran", "10.0.0.1", &slowOpExec{fakeExec: newExec("iran"), remove: 400 * time.Millisecond})
	var wg sync.WaitGroup
	errs := make([]error, 5)
	for i := range errs {
		wg.Go(func() {
			_, errs[i] = r.hub.Call(r.ctx, id, "", control.ActRemove, control.NamePayload{Name: "t"})
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("removal %d: %v", i, err)
		}
	}
}

// A caller that gives up does not free the server: the operation still runs
// there, so the next one keeps waiting and its own time has not started.
func TestAbandonedOperationKeepsItsTurn(t *testing.T) {
	r := rigWith(t, hub.Options{OpTimeout: 700 * time.Millisecond})
	ex := &slowOpExec{fakeExec: newExec("iran"), remove: 1200 * time.Millisecond}
	id := r.join("tehran", "10.0.0.1", ex)
	if _, err := r.hub.Call(r.ctx, id, "", control.ActRemove, control.NamePayload{Name: "a"}); err == nil {
		t.Fatal("a 1.2 s removal finished within 0.7 s")
	}
	if _, err := r.hub.Call(r.ctx, id, "", control.ActStart, control.NamePayload{Name: "b"}); err != nil {
		t.Fatalf("the operation behind it: %v", err)
	}
	// Reads never wait for changes.
	go func() { _, _ = r.hub.Call(r.ctx, id, "", control.ActRemove, control.NamePayload{Name: "c"}) }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if _, err := r.hub.Call(r.ctx, id, "", control.ActStatus, control.NamePayload{}); err != nil || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("status during a removal: %v after %v", err, time.Since(start))
	}
}

// A waiting caller that is canceled leaves the queue at once, and an
// operation of a server that disconnects does not block the next session.
func TestQueueLetsGo(t *testing.T) {
	r := rigWith(t, hub.Options{OpTimeout: 5 * time.Second})
	id := r.join("tehran", "10.0.0.1", &slowOpExec{fakeExec: newExec("iran"), remove: 1500 * time.Millisecond})
	first := make(chan error, 1)
	go func() {
		_, err := r.hub.Call(r.ctx, id, "", control.ActRemove, control.NamePayload{Name: "a"})
		first <- err
	}()
	time.Sleep(100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(r.ctx, 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := r.hub.Call(ctx, id, "", control.ActStart, control.NamePayload{Name: "b"}); err == nil || time.Since(start) > time.Second {
		t.Fatalf("canceled wait: %v after %v", err, time.Since(start))
	}
	r.hub.DropNodeForTest(id)
	if err := <-first; err == nil {
		t.Fatal("the call survived the lost connection")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, err := r.hub.Call(r.ctx, id, "", control.ActStart, control.NamePayload{Name: "b"})
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after reconnecting: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// probeGate holds the test of one tunnel until released.
type probeGate struct {
	*fakeExec
	hold             string
	entered, release chan struct{}
}

func (p *probeGate) Test(ctx context.Context, name string) (control.TestResult, error) {
	if name == p.hold {
		select {
		case p.entered <- struct{}{}:
		default:
		}
		select {
		case <-p.release:
		case <-ctx.Done():
		}
	}
	return p.fakeExec.Test(ctx, name)
}

// While one tunnel is probed, another can be deployed between the same two
// servers, but the probed pair itself stays locked.
func TestDeployDoesNotHoldTheServersDuringTheProbe(t *testing.T) {
	r := newRig(t)
	iranEx := &probeGate{fakeExec: newExec("iran"), hold: "slow", entered: make(chan struct{}, 1), release: make(chan struct{})}
	kharejEx := &subnetExec{fakeExec: newExec("kharej")}
	a := r.join("tehran", "10.0.0.1", iranEx)
	b := r.join("frankfurt", "10.0.0.2", kharejEx)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	slow, err := r.hub.PutPair(hub.PairSpec{Name: "slow", Iran: a, Kharej: b, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	fast, err := r.hub.PutPair(hub.PairSpec{Name: "fast", Iran: a, Kharej: b, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	slowDone, removed := make(chan error, 1), make(chan error, 1)
	go func() { _, err := r.hub.Deploy(ctx, slow.ID); slowDone <- err }()
	select {
	case <-iranEx.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the first deploy never probed")
	}
	start := time.Now()
	if _, err := r.hub.Deploy(ctx, fast.ID); err != nil || time.Since(start) > 3*time.Second {
		t.Fatalf("second deploy: %v after %v", err, time.Since(start))
	}
	go func() { removed <- r.hub.RemovePair(ctx, slow.ID) }()
	select {
	case err := <-removed:
		t.Fatalf("the pair was removed in the middle of its deploy (%v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(iranEx.release)
	if err := <-slowDone; err != nil {
		t.Fatalf("first deploy: %v", err)
	}
	if err := <-removed; err != nil {
		t.Fatalf("removal after the deploy: %v", err)
	}
}
