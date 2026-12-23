package hub_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/hub"
)

func tryTrial(r *rig, iran, kharej string, methods ...string) ([]hub.TrialResult, error) {
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var got []hub.TrialResult
	err := r.hub.Trial(ctx, hub.TrialRequest{Iran: iran, Kharej: kharej, Methods: methods, Ports: []string{"40080"}},
		func(x hub.TrialResult) { got = append(got, x) })
	return got, err
}

// A test tunnel whose removal failed in one test and again at the start of the
// next was never retried: it kept the test port, so every method of every
// later test failed until the owner deleted it by hand.
func TestLeftoverTestTunnelIsRetriedUntilItIsGone(t *testing.T) {
	r := newRig(t)
	iranEx, kharejEx := newPortExec("iran"), newPortExec("kharej")
	r.join("tehran", "10.0.0.1", iranEx)
	r.join("frankfurt", "10.0.0.2", kharejEx)
	setFail := func(n int) {
		iranEx.strictExec.mu.Lock()
		iranEx.removeFail = n
		iranEx.strictExec.mu.Unlock()
	}
	setFail(1000)
	if _, err := tryTrial(r, "tehran", "frankfurt", "gre", "tcp"); err == nil {
		t.Fatal("test 1 must stop: its tunnel could not be removed")
	}
	// Still stuck: say which tunnel on which server, and try only methods it
	// does not disturb.
	for i := 2; i <= 3; i++ {
		if err := r.hub.StartTrial(trialReq("gre")); err != nil {
			t.Fatal(err)
		}
		v := r.finished()
		notes := strings.Join(v.Notes, "\n")
		if v.Error != "" || len(v.Results) != 1 || v.Results[0].OK || !strings.Contains(v.Results[0].Error, `not tried: test tunnel "trial-old"`) ||
			!strings.Contains(notes, `"trial-old"`) || !strings.Contains(notes, "tehran") || !strings.Contains(notes, "could not be removed") {
			t.Fatalf("test %d: %+v", i, v)
		}
	}
	setFail(0)
	got, err := tryTrial(r, "tehran", "frankfurt", "gre", "tcp")
	if err != nil || len(got) != 2 || !got[0].OK || !got[1].OK {
		t.Fatalf("once the server can remove it, tests must work again: err=%v results=%+v", err, got)
	}
	if ps := r.hub.Pairs(); len(ps) != 0 {
		t.Fatalf("leftover still recorded: %+v", ps)
	}
	if n := append(iranEx.names(), kharejEx.names()...); len(n) != 0 {
		t.Fatalf("test tunnels left on the servers: %v", n)
	}
}

// A leftover whose other server is gone must not block tests that do not use
// that server.
func TestLeftoverOnAnOfflineServerDoesNotBlockOtherServers(t *testing.T) {
	r := newRig(t)
	iranEx, k1Ex := newPortExec("iran"), newPortExec("kharej")
	r.join("tehran", "10.0.0.1", iranEx)
	_, stop := r.joinStoppable("frankfurt", "10.0.0.2", k1Ex)
	r.join("helsinki", "10.0.0.3", newPortExec("kharej"))
	k1Ex.strictExec.mu.Lock()
	k1Ex.removeFail = 1000
	k1Ex.strictExec.mu.Unlock()
	if _, err := tryTrial(r, "tehran", "frankfurt", "gre"); err == nil {
		t.Fatal("the first test must leave a tunnel on frankfurt")
	}
	stop()
	got, err := tryTrial(r, "tehran", "helsinki", "gre")
	if err != nil || len(got) != 1 || !got[0].OK {
		t.Fatalf("err=%v results=%+v", err, got)
	}
}
