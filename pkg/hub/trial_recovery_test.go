package hub_test

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// strictExec behaves like a real node store: a tunnel name cannot be reused
// while the previous tunnel with that name still exists.
type strictExec struct {
	*fakeExec
	mu         sync.Mutex
	exists     map[string]bool
	removeFail int
}

func newStrict(role string) *strictExec {
	return &strictExec{fakeExec: newExec(role), exists: map[string]bool{}}
}

func (s *strictExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.exists[tc.Name] {
		return control.TunnelResult{}, fmt.Errorf("a tunnel named %q already exists", tc.Name)
	}
	r, err := s.fakeExec.Create(tc)
	if err == nil {
		s.exists[tc.Name] = true
	}
	return r, err
}

func (s *strictExec) Remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removeFail > 0 {
		s.removeFail--
		return fmt.Errorf("tunnel service is still active")
	}
	if err := s.fakeExec.Remove(name); err != nil {
		return err
	}
	delete(s.exists, name)
	return nil
}

// A tunnel named like a test tunnel (left by an old version, or the owner's)
// used to make every later trial fail. It cannot be told whose it is, so it
// stays, and the trial finishes every method.
func TestTrialRunsEveryMethodNextToTunnelsNamedLikeATest(t *testing.T) {
	r := newRig(t)
	iranEx := newStrict("iran")
	named := []string{"trial", "tr-0a6f0", "tr-0a6f05d"} // all versions' names
	for _, name := range named {
		iranEx.exists[name] = true
		iranEx.running[name] = true
	}
	kharejEx := newStrict("kharej")
	r.join("tehran", "10.0.0.1", iranEx)
	r.join("frankfurt", "10.0.0.2", kharejEx)

	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var got []hub.TrialResult
	err := r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"gre", "tcp"}},
		func(x hub.TrialResult) { got = append(got, x) })
	if err != nil {
		t.Fatalf("trial failed: %v", err)
	}
	if len(got) != 2 || !got[0].OK || !got[1].OK {
		t.Fatalf("methods failed after a leftover trial tunnel: %+v", got)
	}
	iranEx.mu.Lock()
	left := slices.Sorted(maps.Keys(iranEx.exists))
	iranEx.mu.Unlock()
	if want := slices.Sorted(slices.Values(named)); !slices.Equal(left, want) {
		t.Fatalf("iran has %v, want %v", left, want)
	}
	if ps := r.hub.Pairs(); len(ps) != 0 {
		t.Fatalf("trial pair left in hub: %+v", ps)
	}
}

// A removal that fails once while the service is still stopping must be
// retried, not abort the rest of the trial.
func TestTrialRetriesTestTunnelRemoval(t *testing.T) {
	r := newRig(t)
	iranEx := newStrict("iran")
	iranEx.removeFail = 1
	r.join("tehran", "10.0.0.1", iranEx)
	r.join("frankfurt", "10.0.0.2", newStrict("kharej"))

	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var got []hub.TrialResult
	err := r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"gre", "tcp"}},
		func(x hub.TrialResult) { got = append(got, x) })
	if err != nil {
		t.Fatalf("trial failed: %v", err)
	}
	if len(got) != 2 || !got[0].OK || !got[1].OK {
		t.Fatalf("results = %+v", got)
	}
	if ps := r.hub.Pairs(); len(ps) != 0 {
		t.Fatalf("trial pair left in hub: %+v", ps)
	}
}
