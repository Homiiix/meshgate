package hub_test

import (
	"context"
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

// slowRemoveExec takes long to remove (a server that answers slowly).
type slowRemoveExec struct {
	*fakeExec
	delay time.Duration
}

func (s *slowRemoveExec) Remove(name string) error {
	time.Sleep(s.delay)
	return s.fakeExec.Remove(name)
}

// Forge re-review 2: an import cut off by the budget still completes on
// Kharej; while Iran's removal is slow, Kharej's removal must not wait for it
// or share its deadline. Checked by the end state on both servers.
func TestCutOffImportIsRolledBackOnBothServers(t *testing.T) {
	defer hub.SetTrialInstallBudget(400 * time.Millisecond)()
	r := newRig(t)
	iranEx := &slowRemoveExec{fakeExec: newExec("iran"), delay: 1500 * time.Millisecond}
	kharejEx := &slowImportExec{fakeExec: newExec("kharej"), delay: 1 * time.Second}
	r.join("tehran", "10.0.0.1", iranEx)
	r.join("frankfurt", "10.0.0.2", kharejEx)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var got []hub.TrialResult
	_ = r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"gre"}},
		func(x hub.TrialResult) { got = append(got, x) })
	if len(got) != 1 || got[0].OK {
		t.Fatalf("results: %+v", got)
	}
	for name, ex := range map[string]*fakeExec{"iran": iranEx.fakeExec, "kharej": kharejEx.fakeExec} {
		ex.mu.Lock()
		running := ex.running["trial"]
		ex.mu.Unlock()
		if running {
			t.Fatalf("test tunnel still running on %s after the trial", name)
		}
	}
	for _, p := range r.hub.Pairs() {
		if p.Name == "trial" {
			t.Fatalf("trial pair still recorded: %+v", p)
		}
	}
}
