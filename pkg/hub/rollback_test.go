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
	delay   time.Duration
	removed chan struct{} // closed on the first successful Remove
	once    sync.Once
}

func (s *slowImportExec) Import(p control.ImportPayload) (control.TunnelResult, error) {
	time.Sleep(s.delay)
	return s.fakeExec.Import(p)
}

func (s *slowImportExec) Remove(name string) error {
	err := s.fakeExec.Remove(name)
	if err == nil {
		s.once.Do(func() { close(s.removed) })
	}
	return err
}

// gatedRemoveExec does not finish a removal until the other server's removal
// has happened: serialized cleanup (Iran first, then Kharej) waits here until
// the gate's long timeout, which the test detects.
type gatedRemoveExec struct {
	*fakeExec
	gate     <-chan struct{}
	timedOut bool
	gmu      sync.Mutex
}

func (g *gatedRemoveExec) Remove(name string) error {
	select {
	case <-g.gate:
	case <-time.After(8 * time.Second):
		g.gmu.Lock()
		g.timedOut = true
		g.gmu.Unlock()
	}
	return g.fakeExec.Remove(name)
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

// Forge re-reviews 2/3: an import cut off by the budget still completes on
// Kharej. Kharej's removal must proceed while Iran's is blocked (parallel,
// separate deadlines), and both servers end clean.
func TestCutOffImportIsRolledBackOnBothServersInParallel(t *testing.T) {
	defer hub.SetTrialInstallBudget(400 * time.Millisecond)()
	r := newRig(t)
	kharejEx := &slowImportExec{fakeExec: newExec("kharej"), delay: time.Second, removed: make(chan struct{})}
	iranEx := &gatedRemoveExec{fakeExec: newExec("iran"), gate: kharejEx.removed}
	r.join("tehran", "10.0.0.1", iranEx)
	r.join("frankfurt", "10.0.0.2", kharejEx)
	cutOffTrial(t, r)
	iranEx.gmu.Lock()
	serial := iranEx.timedOut
	iranEx.gmu.Unlock()
	if serial {
		t.Fatal("Kharej's removal waited for Iran's: rollback is serialized")
	}
	for name, ex := range map[string]*fakeExec{"iran": iranEx.fakeExec, "kharej": kharejEx.fakeExec} {
		ex.mu.Lock()
		running := ex.running["trial"]
		ex.mu.Unlock()
		if running {
			t.Fatalf("test tunnel still running on %s", name)
		}
	}
	for _, p := range r.hub.Pairs() {
		if p.Name == "trial" || p.IranTunnel != "" || p.KharejTunnel != "" {
			t.Fatalf("pair still recorded: %+v", p)
		}
	}
}

// A rollback removal that fails stays recorded on the pair (kept visible as
// trial-old*), and removing the pair later retries it and succeeds.
func TestFailedRollbackRemovalStaysRecordedAndRetries(t *testing.T) {
	defer hub.SetTrialInstallBudget(400 * time.Millisecond)()
	r := newRig(t)
	kharejEx := &slowImportExec{fakeExec: newExec("kharej"), delay: time.Second, removed: make(chan struct{})}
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
	kharejEx.removeErr = nil
	kharejEx.mu.Unlock()
	if err := r.hub.RemovePair(r.ctx, left.ID); err != nil {
		t.Fatalf("retry: %v", err)
	}
	kharejEx.mu.Lock()
	running := kharejEx.running[left.KharejTunnel]
	kharejEx.mu.Unlock()
	if running {
		t.Fatal("retry did not remove the Kharej tunnel")
	}
}
