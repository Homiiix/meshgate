package hub_test

// Edits and redeploys next to tests: a working tunnel is not lost to a test, a
// test tunnel is only ever removed by its identity, and what only looks like
// one stays.

import (
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// trialDuringEdit edits p to a method its servers refuse, and begins a test
// after the old tunnel is gone and before the new one is refused.
func trialDuringEdit(t *testing.T, r *rig, w *world, iran *trialExec, p hub.Pair, method string) []hub.TrialResult {
	t.Helper()
	w.createErr["wireguard"] = errors.New("no space left on device")
	type outcome struct {
		got []hub.TrialResult
		err error
	}
	tested := make(chan outcome, 1)
	iran.fakeExec.mu.Lock()
	iran.onSubnets = func() {
		if iran.has(p.IranTunnel) {
			t.Error("the old tunnel is still there")
		}
		go func() { got, err := r.trial(trialReq(method)); tested <- outcome{got, err} }()
		time.Sleep(500 * time.Millisecond) // the test has begun, or was refused
	}
	iran.fakeExec.mu.Unlock()
	spec := p.PairSpec
	spec.Method, spec.Ports = "wireguard", []string{"443"}
	q, err := r.hub.EditPair(r.ctx, p.ID, spec)
	if err == nil || !strings.Contains(err.Error(), "previous settings are running again") || q.State != hub.StateHealthy || q.Method != p.Method || !slices.Equal(q.Ports, p.Ports) || !iran.has(q.IranTunnel) {
		t.Fatalf("not restored: %v %+v", err, q)
	}
	o := <-tested
	if o.err != nil || len(o.got) != 1 {
		t.Fatalf("%v %+v", o.err, o.got)
	}
	return o.got
}

// While an edit is tried the old tunnel is gone and no tunnel of the owner uses
// its wire. A test that began then would stand in the way of the restore.
func TestNoTestTakesTheOldTunnelsWireDuringAnEdit(t *testing.T) {
	w := newWorld()
	r, iran, _ := trialRig(t, w)
	a, b := r.nodeIDs()
	p := r.own(hub.PairSpec{Name: "mine", Iran: a, Kharej: b, Method: "xfrm-ipsec"})
	got := trialDuringEdit(t, r, w, iran, p, "vti")
	if got[0].OK || !strings.Contains(got[0].Error, "not tried") || !strings.Contains(got[0].Error, `"mine"`) {
		t.Errorf("%+v", got[0])
	}
	if made := iran.madeMethods(); slices.Contains(made, "vti") {
		t.Errorf("created %v", made)
	}
}

// Nor may a test take the old tunnel's port.
func TestNoTestTakesTheOldTunnelsPortDuringAnEdit(t *testing.T) {
	w := newWorld()
	r, iran, _ := trialRig(t, w)
	a, b := r.nodeIDs()
	p := r.own(hub.PairSpec{Name: "mine", Iran: a, Kharej: b, Method: "gre", Ports: []string{"40080"}})
	if got := trialDuringEdit(t, r, w, iran, p, "tcp"); !got[0].OK {
		t.Errorf("%+v", got[0])
	}
	for _, tc := range iran.created {
		if tc.Method == "tcp" && slices.Contains(tc.Ports, "40080") {
			t.Error("the test took the port of the tunnel being edited")
		}
	}
}

// A leftover of a test that conflicts with a running tunnel refuses every
// change that would rebuild it, and the tunnel goes on as it was.
func TestChangesRefusedByALeftoverTouchNothing(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, time.Hour, time.Hour)
	r, iran, kharej := trialRig(t, newWorld())
	a, b := r.nodeIDs()
	p := r.own(hub.PairSpec{Name: "mine", Iran: a, Kharej: b, Method: "xfrm-ipsec"})
	old, err := r.hub.PutPairUnchecked(hub.PairSpec{Name: "trial", Iran: a, Kharej: b, Method: "vti"})
	if err == nil {
		_, err = r.hub.Deploy(r.ctx, old.ID)
	}
	if err != nil {
		t.Fatal(err)
	}
	r.restart() // the test died with the hub
	other, ports := p.PairSpec, p.PairSpec
	other.Method, ports.Ports = "wireguard", []string{"444"}
	for _, c := range []struct {
		what, says string
		change     func() (hub.Pair, error)
	}{
		{"edit", "edit not applied", func() (hub.Pair, error) { return r.hub.EditPair(r.ctx, p.ID, ports) }},
		// The new method has no conflict, but it could not be undone.
		{"edit of the method", "edit not applied", func() (hub.Pair, error) { return r.hub.EditPair(r.ctx, p.ID, other) }},
		{"redeploy", "not redeployed", func() (hub.Pair, error) { return r.hub.Deploy(r.ctx, p.ID) }},
		{"backup method", "edit not applied", func() (hub.Pair, error) { return r.hub.SetBackupMethod(r.ctx, p.ID, "gre") }},
	} {
		q, err := c.change()
		if err == nil || !strings.Contains(err.Error(), c.says) || !strings.Contains(err.Error(), "trial-old") || q.LastError != err.Error() {
			t.Errorf("%s: %v, shown %q", c.what, err, q.LastError)
		}
		if q.State != hub.StateHealthy || q.Method != p.Method || q.BackupMethod != "" || len(q.Ports) != 0 ||
			q.IranTunnel != p.IranTunnel || q.KharejTunnel != p.KharejTunnel {
			t.Errorf("%s changed the pair: %+v", c.what, q)
		}
	}
	if len(iran.removals())+len(kharej.removals()) != 0 || len(iran.created) != 2 {
		t.Errorf("removed %v %v, created %v", iran.removals(), kharej.removals(), iran.madeMethods())
	}
}

// waitRig has a tunnel between tehran and frankfurt, a server that can go away
// for good, and a third server, helsinki.
func waitRig(t *testing.T, w *world) (r *rig, iran *trialExec, p hub.Pair, helsinki string, stop func()) {
	r = newRig(t)
	iran = &trialExec{fakeExec: newExec("iran"), w: w, cores: 16}
	a := r.join("tehran", "10.0.0.1", iran)
	b, stop := r.joinStoppable("frankfurt", "10.0.0.2", &trialExec{fakeExec: newExec("kharej"), w: w, cores: 16})
	helsinki = r.join("helsinki", "10.0.0.3", &trialExec{fakeExec: newExec("kharej"), w: w, cores: 16})
	return r, iran, r.own(hub.PairSpec{Name: "mine", Iran: a, Kharej: b, Method: "wireguard"}), helsinki, stop
}

func wantUntouched(t *testing.T, r *rig, iran *trialExec, p hub.Pair, err error) {
	t.Helper()
	q, _ := r.hub.Pair(p.ID)
	if err == nil || !strings.Contains(err.Error(), "frankfurt is offline") || q.LastError != err.Error() {
		t.Errorf("err = %v, shown %q", err, q.LastError)
	}
	if q.State != hub.StateHealthy || q.Kharej != p.Kharej || q.Method != p.Method || q.IranTunnel != p.IranTunnel || q.KharejTunnel != p.KharejTunnel || !iran.has(p.IranTunnel) {
		t.Errorf("the tunnel changed: %+v", q)
	}
}

// An edit may wait minutes for a test. What was checked before must still hold
// when the running tunnel is about to go.
func TestEditChecksAgainAfterWaitingForATest(t *testing.T) {
	w := newWorld()
	r, iran, p, helsinki, stop := waitRig(t, w)
	reached, release := w.blockSpeed()
	defer release()
	req := trialReq("vti")
	req.Kharej = "helsinki"
	if err := r.hub.StartTrial(req); err != nil {
		t.Fatal(err)
	}
	reachedSpeed(t, reached)
	spec := p.PairSpec
	spec.Kharej, spec.Method = helsinki, "xfrm-ipsec"
	done := make(chan error, 1)
	go func() { _, err := r.hub.EditPair(r.ctx, p.ID, spec); done <- err }()
	time.Sleep(300 * time.Millisecond) // it waits for the test
	stop()
	release()
	wantUntouched(t, r, iran, p, <-done)
	r.finished()
}

// A redeploy may wait for another deploy on the same server.
func TestRedeployChecksAgainAfterWaitingForItsTurn(t *testing.T) {
	r, iran, p, helsinki, stop := waitRig(t, newWorld())
	other, err := r.hub.PutPair(hub.PairSpec{Name: "other", Iran: p.Iran, Kharej: helsinki, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	reached, hold := make(chan struct{}), make(chan struct{})
	iran.fakeExec.mu.Lock()
	iran.onSubnets = func() { close(reached); <-hold }
	iran.fakeExec.mu.Unlock()
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { _, err := r.hub.Deploy(r.ctx, other.ID); first <- err }()
	<-reached
	go func() { _, err := r.hub.Deploy(r.ctx, p.ID); second <- err }()
	time.Sleep(300 * time.Millisecond) // it waits for its turn
	stop()
	close(hold)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	wantUntouched(t, r, iran, p, <-second)
}

// busyExec refuses to remove a test tunnel a few times.
type busyExec struct {
	*trialExec
	busy atomic.Int32
}

func (e *busyExec) RemoveTest(p control.RemoveTestPayload) (control.RemoveTestResult, error) {
	if e.busy.Add(-1) >= 0 {
		return control.RemoveTestResult{}, errors.New("tunnel service is still active")
	}
	return e.trialExec.RemoveTest(p)
}

// fullLeftover is a rig with a tcp test tunnel that is still on both servers.
func fullLeftover(t *testing.T, w *world) (*rig, *trialExec, *busyExec, hub.Pair) {
	t.Helper()
	hub.SetTrialTimers(t, time.Second, time.Hour, time.Hour)
	r := newRig(t)
	iran := &trialExec{fakeExec: newExec("iran"), w: w, cores: 16}
	kharej := &busyExec{trialExec: &trialExec{fakeExec: newExec("kharej"), w: w, cores: 16}}
	r.join("tehran", "10.0.0.1", iran)
	r.join("frankfurt", "10.0.0.2", kharej)
	busy := errors.New("tunnel service is still active")
	w.removeErr["irantcp"], w.removeErr["kharejtcp"] = busy, busy
	if _, err := r.trial(trialReq("tcp")); err == nil {
		t.Fatal("no leftover")
	}
	w.heal()
	ps := r.hub.Pairs()
	if len(ps) != 1 || !ps[0].Trial || ps[0].TestID == "" || ps[0].IranTunnel == "" || ps[0].KharejTunnel == "" {
		t.Fatalf("%+v", ps)
	}
	return r, iran, kharej, ps[0]
}

// Taking over a leftover removes the test tunnel first. If one server does not,
// the pair stays that leftover, with the identity the retry needs, and nothing
// is built from its settings.
func TestTakingOverALeftoverKeepsItsIdentityUntilItIsGone(t *testing.T) {
	for _, how := range []string{"edit", "deploy"} {
		for _, replaced := range []bool{false, true} {
			t.Run(how+map[bool]string{true: "/replaced"}[replaced], func(t *testing.T) {
				r, iran, kharej, old := fullLeftover(t, newWorld())
				take := func() (hub.Pair, error) {
					if how == "deploy" {
						return r.hub.Deploy(r.ctx, old.ID)
					}
					spec := old.PairSpec
					spec.Name, spec.Method = "mine", "ws"
					return r.hub.EditPair(r.ctx, old.ID, spec)
				}
				if replaced { // the owner has a tunnel of that name there by now
					kharej.replace(old.KharejTunnel, "tcp")
				}
				kharej.busy.Store(1)
				q, err := take()
				if err == nil || !strings.Contains(err.Error(), "still active") {
					t.Fatalf("err = %v", err)
				}
				if !q.Trial || q.TestID != old.TestID || q.IranTunnel != "" || q.KharejTunnel != old.KharejTunnel || q.Name != old.Name || q.Method != "tcp" {
					t.Fatalf("after one side failed: %+v", q)
				}
				if len(iran.created) != 1 || !kharej.has(old.KharejTunnel) {
					t.Fatalf("created %v", iran.madeMethods())
				}
				q, err = take()
				if err != nil || q.Trial || q.TestID != "" || q.State != hub.StateHealthy || !iran.has(q.IranTunnel) || !kharej.has(q.KharejTunnel) {
					t.Fatalf("retry: %v %+v", err, q)
				}
				if iran.has(old.IranTunnel) || kharej.has(old.KharejTunnel) != replaced {
					t.Fatalf("the test tunnel: iran %v, kharej %v", iran.has(old.IranTunnel), kharej.has(old.KharejTunnel))
				}
			})
		}
	}
}

// Nobody misses a leftover: when the settings it was edited to do not work, it
// does not come back as a tunnel of the owner.
func TestFailedEditDoesNotBringALeftoverBack(t *testing.T) {
	w := newWorld()
	r, iran, kharej, old := fullLeftover(t, w)
	w.createErr["ws"] = errors.New("no space left on device")
	spec := old.PairSpec
	spec.Name, spec.Method = "mine", "ws"
	q, err := r.hub.EditPair(r.ctx, old.ID, spec)
	if err == nil || strings.Contains(err.Error(), "previous") || q.State != hub.StateFailed || q.Name != "mine" || q.Trial || q.TestID != "" || q.IranTunnel+q.KharejTunnel != "" {
		t.Fatalf("%v %+v", err, q)
	}
	if len(iran.running)+len(kharej.running) != 0 {
		t.Fatalf("iran %v, kharej %v", iran.running, kharej.running)
	}
}

// A test tunnel the owner took over is a tunnel worth restoring, but what is
// built then is not the one the test made.
func TestRestoreDoesNotReviveATestIdentity(t *testing.T) {
	for _, partly := range []bool{false, true} {
		t.Run(map[bool]string{false: "refused", true: "removed from one server"}[partly], func(t *testing.T) {
			w := newWorld()
			r, iran, kharej, old := fullLeftover(t, w)
			g, err := r.hub.PutGroup("", hub.GroupSpec{Name: "g", Iran: old.Iran, Port: 9000, Members: []hub.GroupMemberSpec{{Pair: old.ID, Target: 443}}})
			if err == nil {
				err = r.hub.RemoveGroup(r.ctx, g.ID, true)
			}
			if err != nil {
				t.Fatal(err)
			}
			if partly {
				kharej.busy.Store(1)
			} else {
				w.createErr["ws"] = errors.New("no space left on device")
			}
			spec := old.PairSpec
			spec.Name, spec.Method = "mine", "ws"
			q, err := r.hub.EditPair(r.ctx, old.ID, spec)
			if err == nil || !strings.Contains(err.Error(), "previous settings are running again") || q.State != hub.StateHealthy || q.Method != "tcp" || q.Trial || q.TestID != "" {
				t.Fatalf("%v %+v", err, q)
			}
			if _, err := r.trial(trialReq("wireguard")); err != nil || !iran.has(q.IranTunnel) || !kharej.has(q.KharejTunnel) {
				t.Fatalf("a later test removed it: %v", err)
			}
		})
	}
}

// ownersExec is a server where the owner has a tunnel with whatever name the
// hub picks for a test, and where the answer that says so is lost.
type ownersExec struct {
	*trialExec
	lose func()
}

func (e *ownersExec) taken(name, method string) (control.TunnelResult, error) {
	e.setLocal(control.TunnelStatus{Name: name, Method: method, Peers: []string{"10.9.9.9"}})
	e.lose()
	return control.TunnelResult{}, errors.New("already exists")
}

func (e *ownersExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	if e.lose == nil {
		return e.trialExec.Create(tc)
	}
	return e.taken(tc.Name, tc.Method)
}

func (e *ownersExec) Import(p control.ImportPayload) (control.TunnelResult, error) {
	if e.lose == nil {
		return e.trialExec.Import(p)
	}
	tc, _ := catalog.DecodeSetupLink(p.Link)
	return e.taken(tc.Name, tc.Method)
}

// The name of a test tunnel proves nothing, also when the hub does not know
// what became of its own create.
func TestLostAnswerNeverRemovesATunnelNamedLikeATest(t *testing.T) {
	for _, side := range []string{"iran", "kharej"} {
		t.Run(side, func(t *testing.T) {
			hub.SetTrialTimers(t, time.Second, 50*time.Millisecond, 100*time.Millisecond)
			w := newWorld()
			r := newRig(t)
			iran := &ownersExec{trialExec: &trialExec{fakeExec: newExec("iran"), w: w, cores: 16}}
			kharej := &ownersExec{trialExec: &trialExec{fakeExec: newExec("kharej"), w: w, cores: 16}}
			a, b := r.join("tehran", "10.0.0.1", iran), r.join("frankfurt", "10.0.0.2", kharej)
			ex, id, other := iran, a, kharej
			if side == "kharej" {
				ex, id, other = kharej, b, iran
			}
			other.setLocal(control.TunnelStatus{Name: "trial", Method: "tcp"}, control.TunnelStatus{Name: "tr-0a6f0", Method: "tcp"})
			ex.lose = func() { r.hub.DropNodeForTest(id) }
			got, err := r.trial(trialReq("tcp"))
			if err != nil || len(got) != 1 || got[0].OK {
				t.Fatalf("%v %+v", err, got)
			}
			ex.fakeExec.mu.Lock()
			name := ex.local[0].Name
			ex.fakeExec.mu.Unlock()
			r.swap(id, func() {}) // its cleanup looks for lost test tunnels
			time.Sleep(400 * time.Millisecond)
			if _, err := r.trial(trialReq("nosuchmethod")); err == nil {
				t.Fatal("tested an unknown method")
			}
			if !ex.has(name) || !other.has("trial") || !other.has("tr-0a6f0") {
				t.Fatalf("an owner's tunnel is gone: removed %v and %v", ex.removals(), other.removals())
			}
			if ps := r.hub.Pairs(); len(ps) != 0 {
				t.Fatalf("still waiting for a test tunnel: %+v", ps)
			}
		})
	}
}
