package hub_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// delayExec delays Create and Test, and counts Test calls.
type delayExec struct {
	*fakeExec
	create, test time.Duration
	tests        atomic.Int32
}

func (d *delayExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	time.Sleep(d.create)
	return d.fakeExec.Create(tc)
}

func (d *delayExec) Test(ctx context.Context, name string) (control.TestResult, error) {
	d.tests.Add(1)
	select {
	case <-time.After(d.test):
	case <-ctx.Done():
		return control.TestResult{Name: name, Detail: "test timed out"}, nil
	}
	return d.fakeExec.Test(ctx, name)
}

func runOne(t *testing.T, r *rig, ex *delayExec) hub.TrialResult {
	t.Helper()
	r.join("tehran", "10.0.0.1", ex)
	r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	var got []hub.TrialResult
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	_ = r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"gre"}, PerTry: 2},
		func(x hub.TrialResult) { got = append(got, x) })
	if len(got) != 1 {
		t.Fatalf("results: %+v", got)
	}
	return got[0]
}

// Install finishing just inside its budget: the probe still gets its own
// full window (here 2 s) even though it outlasts what was left of the budget.
func TestTrialProbeGetsItsWindowAfterASlowInstall(t *testing.T) {
	defer hub.SetTrialInstallBudget(1500 * time.Millisecond)()
	r := newRig(t)
	ex := &delayExec{fakeExec: newExec("iran"), create: 1000 * time.Millisecond, test: 1200 * time.Millisecond}
	if got := runOne(t, r, ex); !got.OK {
		t.Fatalf("probe was cut by the install budget: %+v", got)
	}
}

// Install past its budget: the method fails and is never probed.
func TestTrialInstallPastItsBudgetIsNotProbed(t *testing.T) {
	defer hub.SetTrialInstallBudget(300 * time.Millisecond)()
	r := newRig(t)
	ex := &delayExec{fakeExec: newExec("iran"), create: 1500 * time.Millisecond}
	got := runOne(t, r, ex)
	if got.OK {
		t.Fatalf("passed after a timed-out install: %+v", got)
	}
	time.Sleep(1500 * time.Millisecond) // the slow create returns; nothing may probe after it
	if n := ex.tests.Load(); n != 0 {
		t.Fatalf("probed %d times after the install budget ran out", n)
	}
}

// Close ends a CLI trial started with a background context, waits for it to
// remove its test tunnel, and admits no new trial afterwards.
func TestCloseEndsEveryTrialAndWaitsForCleanup(t *testing.T) {
	r := newRig(t)
	slow := &slowCreateExec{fakeExec: newExec("iran"), entered: make(chan struct{}, 1), release: make(chan struct{})}
	iran := r.join("tehran", "10.0.0.1", slow)
	kharej := r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	done := make(chan error, 1)
	go func() {
		done <- r.hub.Trial(context.Background(), hub.TrialRequest{Iran: iran, Kharej: kharej, Methods: []string{"gre", "vxlan"}}, func(hub.TrialResult) {})
	}()
	select {
	case <-slow.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("trial never reached the node")
	}
	closed := make(chan struct{})
	go func() { r.hub.Close(); close(closed) }()
	time.Sleep(200 * time.Millisecond)
	close(slow.release) // the node finishes its create; the trial must now stop and clean up
	select {
	case err := <-done:
		t.Logf("trial err: %v", err)
		if err == nil {
			t.Fatal("trial ran to completion after Close")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("trial ignored Close")
	}
	select {
	case <-closed:
	case <-time.After(20 * time.Second):
		t.Fatal("Close did not return")
	}
	slow.mu.Lock()
	removed := strings.Join(slow.removed, ",")
	slow.mu.Unlock()
	if removed == "" || !strings.Contains(removed, "tr-") && removed != "trial" && !strings.HasPrefix(removed, "trial,") {
		t.Fatalf("test tunnel not removed before shutdown (removed: %q)", removed)
	}
	if err := r.hub.StartTrial(hub.TrialRequest{Iran: iran, Kharej: kharej, Methods: []string{"gre"}}); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("trial admitted after Close: %v", err)
	}
}
