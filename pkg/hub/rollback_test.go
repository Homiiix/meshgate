package hub_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// slowImportExec finishes an import only after the hub's install budget has
// run out (the hub gives up, the node completes it anyway).
type slowImportExec struct {
	*fakeExec
	delay time.Duration
}

func (s *slowImportExec) Import(p control.ImportPayload) (control.TunnelResult, error) {
	time.Sleep(s.delay)
	return s.fakeExec.Import(p)
}

// barrier lets a removal finish only once both servers' removals are in
// flight at the same time. Serialized cleanup, in either order, leaves the
// first removal waiting alone until the timeout, which is recorded.
type barrier struct {
	mu       sync.Mutex
	arrived  int
	all      chan struct{}
	timedOut bool
}

func newBarrier() *barrier { return &barrier{all: make(chan struct{})} }

func (b *barrier) wait() {
	b.mu.Lock()
	b.arrived++
	if b.arrived == 2 {
		close(b.all)
	}
	b.mu.Unlock()
	select {
	case <-b.all:
	case <-time.After(8 * time.Second):
		b.mu.Lock()
		b.timedOut = true
		b.mu.Unlock()
	}
}

type barrierExec struct {
	*fakeExec
	b *barrier
}

func (e *barrierExec) Remove(name string) error { e.b.wait(); return e.fakeExec.Remove(name) }

type barrierSlowImport struct {
	*slowImportExec
	b *barrier
}

func (e *barrierSlowImport) Remove(name string) error { e.b.wait(); return e.fakeExec.Remove(name) }

// firstRemoveHangs makes the first removal take longer than the rollback
// budget (the server answers too late); later removals are immediate.
type firstRemoveHangs struct {
	*fakeExec
	hang time.Duration
	once sync.Once
}

func (f *firstRemoveHangs) Remove(name string) error {
	f.once.Do(func() { time.Sleep(f.hang) })
	return f.fakeExec.Remove(name)
}

// slowRemoveImport: import cut off by the budget, removal slow but within
// its own rollback budget.
type slowRemoveImport struct {
	*slowImportExec
	removeDelay time.Duration
}

func (s *slowRemoveImport) Remove(name string) error {
	time.Sleep(s.removeDelay)
	return s.fakeExec.Remove(name)
}

func cutOffTrial(t *testing.T, r *rig) {
	t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 40*time.Second)
	defer cancel()
	var got []hub.TrialResult
	_ = r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"gre"}},
		func(x hub.TrialResult) { got = append(got, x) })
	if len(got) != 1 || got[0].OK {
		t.Fatalf("results: %+v", got)
	}
}

// An import cut off by the budget still completes on Kharej. Both servers'
// removals must be in flight together, and both servers end clean.
func TestCutOffImportIsRolledBackOnBothServersInParallel(t *testing.T) {
	defer hub.SetTrialInstallBudget(400 * time.Millisecond)()
	r := newRig(t)
	b := newBarrier()
	kharejEx := &barrierSlowImport{slowImportExec: &slowImportExec{fakeExec: newExec("kharej"), delay: time.Second}, b: b}
	iranEx := &barrierExec{fakeExec: newExec("iran"), b: b}
	r.join("tehran", "10.0.0.1", iranEx)
	r.join("frankfurt", "10.0.0.2", kharejEx)
	cutOffTrial(t, r)
	b.mu.Lock()
	serial, arrived := b.timedOut, b.arrived
	b.mu.Unlock()
	if serial || arrived != 2 {
		t.Fatalf("removals were not in flight together (arrived=%d, timed out=%v): rollback is serialized", arrived, serial)
	}
	for name, ex := range map[string]*fakeExec{"iran": iranEx.fakeExec, "kharej": kharejEx.fakeExec} {
		ex.mu.Lock()
		running := false
		for _, up := range ex.running {
			running = running || up
		}
		ex.mu.Unlock()
		if running {
			t.Fatalf("test tunnel still running on %s", name)
		}
	}
	if ps := r.hub.Pairs(); len(ps) != 0 {
		t.Fatalf("pair still recorded: %+v", ps)
	}
}

// One side exhausting its cleanup budget does not cut short the other's:
// Iran answers only after its 1.5 s rollback budget; Kharej's removal waits
// ~0.6 s behind its still-running import (nodes run one op at a time) and
// takes 0.5 s, so it finishes inside its own budget and must succeed during
// the rollback itself.
func TestRollbackDeadlinesAreIndependent(t *testing.T) {
	defer hub.SetTrialInstallBudget(400 * time.Millisecond)()
	defer hub.SetRollbackBudget(1500 * time.Millisecond)()
	r := newRig(t)
	iranEx := &firstRemoveHangs{fakeExec: newExec("iran"), hang: 3 * time.Second}
	kharejEx := &slowRemoveImport{slowImportExec: &slowImportExec{fakeExec: newExec("kharej"), delay: time.Second}, removeDelay: 500 * time.Millisecond}
	r.join("tehran", "10.0.0.1", iranEx)
	r.join("frankfurt", "10.0.0.2", kharejEx)
	cutOffTrial(t, r)
	kharejEx.mu.Lock()
	running, removals := false, len(kharejEx.removed)
	for _, up := range kharejEx.running {
		running = running || up
	}
	kharejEx.mu.Unlock()
	// Exactly one Kharej removal: the rollback's own. Had it been cut short,
	// the pair would keep KharejTunnel and the trial's cleanup would remove
	// it a second time.
	if running || removals != 1 {
		t.Fatalf("Kharej removal cut short (running=%v, removals=%d)", running, removals)
	}
}

// A rollback removal that fails stays recorded on the pair, the tunnel really
// is still running there, and removing the pair later removes exactly that
// tunnel and forgets the pair.
func TestFailedRollbackRemovalStaysRecordedAndRetries(t *testing.T) {
	defer hub.SetTrialInstallBudget(400 * time.Millisecond)()
	r := newRig(t)
	kharejEx := &slowImportExec{fakeExec: newExec("kharej"), delay: time.Second}
	kharejEx.removeErr = errors.New("disk full")
	r.join("tehran", "10.0.0.1", newExec("iran"))
	r.join("frankfurt", "10.0.0.2", kharejEx)
	cutOffTrial(t, r)
	var left *hub.Pair
	for _, p := range r.hub.Pairs() {
		if p.KharejTunnel != "" {
			p := p
			left = &p
		}
	}
	if left == nil {
		t.Fatalf("failed Kharej removal not recorded: %+v", r.hub.Pairs())
	}
	kharejEx.mu.Lock()
	wasRunning := kharejEx.running[left.KharejTunnel]
	before := len(kharejEx.removed)
	kharejEx.removeErr = nil
	kharejEx.mu.Unlock()
	if !wasRunning {
		t.Fatalf("recorded tunnel %q is not running on Kharej", left.KharejTunnel)
	}
	if err := r.hub.RemovePair(r.ctx, left.ID); err != nil {
		t.Fatalf("retry: %v", err)
	}
	kharejEx.mu.Lock()
	running := kharejEx.running[left.KharejTunnel]
	retried := append([]string(nil), kharejEx.removed[before:]...)
	kharejEx.mu.Unlock()
	if running || len(retried) == 0 || retried[len(retried)-1] != left.KharejTunnel {
		t.Fatalf("retry did not remove %q (running=%v, removals=%v)", left.KharejTunnel, running, retried)
	}
	if _, ok := r.hub.Pair(left.ID); ok {
		t.Fatal("pair still recorded after a successful retry")
	}
}
