package hub_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/hub"
)

// Forge review B: a test tunnel that cannot be removed stops the trial.
func TestTrialStopsWhenATestTunnelCannotBeRemoved(t *testing.T) {
	r := newRig(t)
	kharejEx := newExec("kharej")
	r.join("tehran", "10.0.0.1", newExec("iran"))
	r.join("frankfurt", "10.0.0.2", kharejEx)
	kharejEx.mu.Lock()
	kharejEx.removeErr = errors.New("disk full")
	kharejEx.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var got []hub.TrialResult
	err := r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"xray", "rathole"}, Ports: []string{"443"}},
		func(t hub.TrialResult) { got = append(got, t) })
	if err == nil || !strings.Contains(err.Error(), "could not be removed") {
		t.Fatalf("err = %v", err)
	}
	if len(got) != 1 || got[0].OK || !got[0].Leftover {
		t.Fatalf("results = %+v (want one, not OK, leftover)", got)
	}
}

// Forge review B: the dashboard and the CLI share one trial slot.
func TestCLITrialIsRefusedWhileADashboardTrialRuns(t *testing.T) {
	r := newRig(t)
	slow := &slowCreateExec{fakeExec: newExec("iran"), entered: make(chan struct{}, 1), release: make(chan struct{})}
	iran := r.join("tehran", "10.0.0.1", slow)
	kharej := r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	if err := r.hub.StartTrial(hub.TrialRequest{Iran: iran, Kharej: kharej, Methods: []string{"gre"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-slow.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("trial never reached the node")
	}
	err := r.hub.Trial(r.ctx, hub.TrialRequest{Iran: iran, Kharej: kharej, Methods: []string{"gre"}}, func(hub.TrialResult) {})
	close(slow.release)
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("second trial: %v", err)
	}
}
