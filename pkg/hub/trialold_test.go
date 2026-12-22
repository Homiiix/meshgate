package hub_test

// Servers that cannot prove which tunnels are a test's: no test runs there, and
// nothing a test left there is ever removed by its name.

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/hub"
)

const updateAll = "meshgate-hub server update -all"

// swap makes a server come back in a new session, after change.
func (r *rig) swap(id string, change func()) {
	change()
	r.hub.DropNodeForTest(id)
	r.wait("the server to leave", func() bool { return !r.online(id) })
	r.wait("the server to return", func() bool { return r.online(id) })
}

// removals lists what the server was told to remove and did, or tried to.
func (e *trialExec) removals() []string {
	e.fakeExec.mu.Lock()
	defer e.fakeExec.mu.Unlock()
	return slices.Clone(e.removed)
}

// restart replaces the hub by a new one with the same state and address.
func (r *rig) restart() {
	r.t.Helper()
	addr, cert := r.srv.Listener.Addr().String(), r.srv.TLS.Certificates[0]
	r.srv.CloseClientConnections()
	r.hub.Close()
	r.srv.Close()
	h, err := hub.New(hub.Options{Dir: r.hub.Dir(), CertSHA256: r.hub.CertSHA256()})
	if err != nil {
		r.t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		r.t.Fatal(err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h.Handler()}, TLS: &tls.Config{Certificates: []tls.Certificate{cert}}}
	srv.StartTLS()
	r.t.Cleanup(func() { h.Close(); srv.Close() })
	r.hub, r.srv = h, srv
	a, b := r.nodeIDs()
	r.wait("both servers to return", func() bool { return r.online(a) && r.online(b) })
}

func TestTrialNeedsServersThatCanCleanUpSafely(t *testing.T) {
	old := func(e *trialExec) { e.old.Store(true) }
	lacks := func(s string) func(*trialExec) { return func(e *trialExec) { e.lacks.Store(&s) } }
	type change = func(*trialExec)
	for name, c := range map[string]struct{ iran, kharej change }{
		"old Iran":                  {iran: old},
		"old Kharej":                {kharej: old},
		"both old":                  {iran: old, kharej: old},
		"Iran lacks remove-test":    {iran: lacks("remove-test")},
		"Kharej lacks remove-test":  {kharej: lacks("remove-test")},
		"Iran lacks fresh-import":   {iran: lacks("fresh-import")},
		"Kharej lacks fresh-import": {kharej: lacks("fresh-import")},
		"one each":                  {iran: lacks("remove-test"), kharej: lacks("fresh-import")},
		"Kharej lacks trial2":       {kharej: lacks("trial2")},
	} {
		t.Run(name, func(t *testing.T) {
			r, iran, kharej := trialRig(t, newWorld())
			for ex, f := range map[*trialExec]change{iran: c.iran, kharej: c.kharej} {
				if f != nil {
					f(ex)
				}
			}
			refused := func(where, text string) {
				t.Helper()
				if !strings.Contains(text, updateAll) || strings.Contains(text, "tehran") != (c.iran != nil) || strings.Contains(text, "frankfurt") != (c.kharej != nil) {
					t.Errorf("%s: %q", where, text)
				}
			}
			req := trialReq("gre", "tcp")
			_, err := r.trial(req)
			refused("Trial", fmt.Sprint(err))
			refused("StartTrial", fmt.Sprint(r.hub.StartTrial(req)))
			if r.hub.TrialStatus() != nil {
				r.finished()
			}
			_, err = r.hub.EstimateTrial(req)
			refused("EstimateTrial", fmt.Sprint(err))
			for _, path := range []string{"/api/trial", "/api/trial/estimate", "/trial"} {
				b, _ := json.Marshal(req)
				rec := httptest.NewRecorder()
				r.hub.AdminHandler().ServeHTTP(rec, httptest.NewRequest("POST", path, bytes.NewReader(b)))
				if rec.Code != http.StatusConflict {
					t.Errorf("%s: status %d", path, rec.Code)
				}
				refused(path, rec.Body.String())
			}
			if len(iran.created)+len(kharej.imported)+len(iran.removals())+len(kharej.removals()) != 0 || len(r.hub.Pairs()) != 0 || r.hub.TrialStatus() != nil {
				t.Fatalf("something was done: %v %v %+v", iran.created, kharej.imported, r.hub.Pairs())
			}
			// They stay connected, and once updated the test runs.
			a, b := r.nodeIDs()
			if !r.online(a) || !r.online(b) {
				t.Fatal("an old server was disconnected")
			}
			for id, ex := range map[string]*trialExec{a: iran, b: kharej} {
				r.swap(id, func() { ex.old.Store(false); ex.lacks.Store(nil) })
			}
			if got, err := r.trial(req); err != nil || len(got) != 2 || !got[0].OK || !got[1].OK || len(r.hub.Pairs()) != 0 {
				t.Fatalf("after the update: %v %+v", err, got)
			}
		})
	}
}

// A server that does not say what it supports, or is away, is not trusted.
func TestTrialNeedsAnAnswerAboutSupport(t *testing.T) {
	r := newRig(t)
	r.join("tehran", "10.0.0.1", olderNode{newExec("iran")}) // from before metrics
	b := r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	r.join("tabriz", "10.0.0.3", newExec("iran"))
	req := trialReq("gre")
	if _, err := r.trial(req); err == nil || !strings.Contains(err.Error(), updateAll) || strings.Contains(err.Error(), "frankfurt") {
		t.Fatalf("err = %v", err)
	}
	r.hub.DropNodeForTest(b)
	r.wait("the server to leave", func() bool { return !r.online(b) })
	req.Iran = "tabriz"
	if _, err := r.trial(req); err == nil || !strings.Contains(err.Error(), "frankfurt") || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("err = %v", err)
	}
	if len(r.hub.Pairs()) != 0 {
		t.Fatalf("%+v", r.hub.Pairs())
	}
}

// What a server said is worth nothing for its next session. Nothing is made
// after a server came back older while the operation waited for its turn.
func TestDowngradeWhileTheCreateIsQueued(t *testing.T) {
	for _, side := range []string{"iran", "kharej"} {
		t.Run(side, func(t *testing.T) {
			hub.SetTrialTimers(t, time.Second, time.Hour, time.Hour)
			r, iran, kharej := trialRig(t, newWorld())
			a, b := r.nodeIDs()
			id, ex := a, iran
			if side == "kharej" {
				id, ex = b, kharej
			}
			swapped := make(chan struct{})
			iran.onSubnets = func() { // the last thing Iran is asked before the create
				go func() {
					defer close(swapped)
					release, err := r.hub.HoldNode(r.ctx, a)
					if err != nil {
						t.Error(err)
						return
					}
					defer release()
					time.Sleep(100 * time.Millisecond) // the create is in the queue
					r.swap(id, func() { ex.old.Store(true) })
				}()
				time.Sleep(100 * time.Millisecond) // it is ahead of the create
			}
			req := trialReq("tcp", "gre")
			req.Concurrency = 1
			got, err := r.trial(req)
			<-swapped
			if err == nil || !strings.Contains(err.Error(), updateAll) || len(got) != 1 || got[0].OK || got[0].Leftover {
				t.Fatalf("%v %+v", err, got)
			}
			if len(iran.created)+len(kharej.imported) != 0 || len(ex.removals()) != 0 || len(r.hub.Pairs()) != 0 {
				t.Fatalf("created %v, imported %v, pairs %+v", iran.created, kharej.imported, r.hub.Pairs())
			}
		})
	}
}

func TestDowngradeBetweenCreateAndImport(t *testing.T) {
	t.Run("downgrade", func(t *testing.T) {
		w := newWorld()
		r, iran, kharej := trialRig(t, w)
		_, b := r.nodeIDs()
		iran.onCreate = func() { r.swap(b, func() { kharej.old.Store(true) }) }
		req := trialReq("tcp", "gre")
		req.Concurrency = 1
		got, err := r.trial(req)
		if err == nil || !strings.Contains(err.Error(), updateAll) || len(got) != 1 || got[0].OK || got[0].Leftover {
			t.Fatalf("%v %+v", err, got)
		}
		if len(kharej.imported) != 0 || len(kharej.removals()) != 0 || len(r.hub.Pairs()) != 0 {
			t.Fatalf("imported %v, pairs %+v", kharej.imported, r.hub.Pairs())
		}
		w.check(t)
	})
	// Reconnecting alone is no reason to fail.
	t.Run("same version", func(t *testing.T) {
		w := newWorld()
		r, iran, _ := trialRig(t, w)
		_, b := r.nodeIDs()
		iran.onCreate = func() { r.swap(b, func() {}) }
		if got, err := r.trial(trialReq("tcp")); err != nil || len(got) != 1 || !got[0].OK || len(r.hub.Pairs()) != 0 {
			t.Fatalf("%v %+v", err, got)
		}
		w.check(t)
	})
}

// During a test the server comes back older, and the owner made a tunnel with
// the name and method of the test tunnel. Whatever cleans up, now or later,
// before or after the update, leaves that one alone.
func TestDowngradedServerKeepsEverythingUntilItIsUpdated(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		for _, stop := range []bool{false, true} {
			t.Run(fmt.Sprintf("replaced %v, stopped %v", replaced, stop), func(t *testing.T) {
				hub.SetTrialTimers(t, time.Second, 50*time.Millisecond, 100*time.Millisecond)
				w := newWorld()
				r, iran, kharej := trialRig(t, w)
				_, b := r.nodeIDs()
				var name string
				w.onSpeed = func(string) {
					name = kharej.imported[0].Name
					r.swap(b, func() {
						kharej.old.Store(true)
						if replaced {
							kharej.replace(name, "tcp")
						}
					})
					if stop {
						r.hub.StopTrial()
					}
				}
				req := trialReq("tcp", "gre")
				req.Concurrency = 1
				if err := r.hub.StartTrial(req); err != nil {
					t.Fatal(err)
				}
				if v := r.finished(); !strings.Contains(v.Error, updateAll) {
					t.Fatalf("%+v", v)
				}
				pending := func(when string) hub.Pair {
					t.Helper()
					if !kharej.has(name) || len(kharej.removals()) != 0 {
						t.Fatalf("%s: removed %v by name", when, kharej.removals())
					}
					ps := r.hub.Pairs()
					if len(ps) != 1 || !ps[0].Trial || ps[0].TestID == "" || ps[0].IranTunnel != "" || ps[0].KharejTunnel != name {
						t.Fatalf("%s: %+v", when, ps)
					}
					return ps[0]
				}
				pending("after the test")
				time.Sleep(300 * time.Millisecond) // several sweeps
				p := pending("while connected")
				if !strings.Contains(p.LastError, updateAll) {
					t.Fatalf("%+v", p)
				}
				r.swap(b, func() {})
				time.Sleep(300 * time.Millisecond)
				pending("after a reconnect")
				r.restart()
				time.Sleep(300 * time.Millisecond)
				pending("after a hub restart")
				// Nor when the owner asks for it.
				spec := p.PairSpec
				spec.Name, spec.Method = "mine", "ws"
				for what, f := range map[string]func() error{
					"delete": func() error { return r.hub.RemovePair(r.ctx, p.ID) },
					"edit":   func() error { _, err := r.hub.EditPair(r.ctx, p.ID, spec); return err },
					"deploy": func() error { _, err := r.hub.Deploy(r.ctx, p.ID); return err },
				} {
					if err := f(); err == nil || !strings.Contains(err.Error(), updateAll) || !strings.Contains(err.Error(), "frankfurt") {
						t.Fatalf("%s: %v", what, err)
					}
					pending(what)
				}
				r.swap(b, func() { kharej.old.Store(false) })
				r.wait("the leftover to be settled", func() bool { return len(r.hub.Pairs()) == 0 })
				if kharej.has(name) != replaced {
					t.Fatalf("after the update: still there %v, replaced %v", kharej.has(name), replaced)
				}
				if len(iran.running) != 0 {
					t.Fatalf("left on Iran: %v", iran.running)
				}
			})
		}
	}
}

// A test tunnel the owner took over goes the same way; tunnels he made need
// none of this.
func TestOwnersTunnelsOnOlderServers(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, time.Hour, time.Hour)
	w := newWorld()
	r, iran, kharej := trialRig(t, w)
	a, b := r.nodeIDs()
	old := leftoverOn(t, r, w, "kharej", "tcp")
	w.heal()
	g, err := r.hub.PutGroup("", hub.GroupSpec{Name: "g", Iran: old.Iran, Port: 9000, Members: []hub.GroupMemberSpec{{Pair: old.ID, Target: 443}}})
	if err == nil {
		err = r.hub.RemoveGroup(r.ctx, g.ID, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	r.swap(a, func() { iran.old.Store(true) })
	r.swap(b, func() { kharej.old.Store(true) })
	n := len(kharej.removals())
	if err := r.hub.RemovePair(r.ctx, old.ID); err == nil || !strings.Contains(err.Error(), updateAll) || !kharej.has(old.KharejTunnel) || len(kharej.removals()) != n {
		t.Fatalf("taken over: %v", err)
	}

	p := r.own(hub.PairSpec{Name: "mine", Iran: a, Kharej: b, Method: "gre"})
	if p, err = r.hub.Deploy(r.ctx, p.ID); err != nil || p.State != hub.StateHealthy {
		t.Fatalf("redeploy: %v %+v", err, p)
	}
	spec := p.PairSpec
	spec.Method = "ws"
	if p, err = r.hub.EditPair(r.ctx, p.ID, spec); err != nil || p.State != hub.StateHealthy {
		t.Fatalf("edit: %v %+v", err, p)
	}
	if err := r.hub.RemovePair(r.ctx, p.ID); err != nil || iran.has(p.IranTunnel) || kharej.has(p.KharejTunnel) {
		t.Fatalf("remove: %v", err)
	}

	r.swap(b, func() { kharej.old.Store(false) })
	if err := r.hub.RemovePair(r.ctx, old.ID); err != nil || kharej.has(old.KharejTunnel) {
		t.Fatalf("after the update: %v", err)
	}
}

// A test tunnel of a version without marks is known by its error text only.
// One refused removal must not turn it into a tunnel to be removed by name.
func TestUnmarkedLeftoverOnAnOlderServer(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, 50*time.Millisecond, 100*time.Millisecond)
	r, _, kharej := trialRig(t, newWorld())
	a, b := r.nodeIDs()
	p, err := r.hub.PutPairUnchecked(hub.PairSpec{Name: "trial", Iran: a, Kharej: b, Method: "gre"})
	if err == nil {
		p, err = r.hub.Deploy(r.ctx, p.ID)
	}
	if err != nil {
		t.Fatal(err)
	}
	kharej.old.Store(true)
	r.restart()
	for range 2 {
		if err := r.hub.RemovePair(r.ctx, p.ID); err == nil || !strings.Contains(err.Error(), updateAll) || !kharej.has(p.KharejTunnel) {
			t.Fatalf("err = %v, removed %v", err, kharej.removals())
		}
	}
	r.swap(b, func() { kharej.old.Store(false) })
	time.Sleep(300 * time.Millisecond)
	if !kharej.has(p.KharejTunnel) {
		t.Fatal("removed without a proof")
	}
	if err := r.hub.RemovePair(r.ctx, p.ID); err != nil || kharej.has(p.KharejTunnel) {
		t.Fatalf("the owner cannot remove it: %v", err)
	}
}

// Told to forget a leftover, the hub still knows how to recognise it.
func TestForgottenLeftoverIsRemovedAfterTheUpdate(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		t.Run(fmt.Sprintf("replaced %v", replaced), func(t *testing.T) {
			hub.SetTrialTimers(t, time.Second, 50*time.Millisecond, 100*time.Millisecond)
			w := newWorld()
			r, _, kharej := trialRig(t, w)
			_, b := r.nodeIDs()
			old := leftoverOn(t, r, w, "kharej", "tcp")
			r.swap(b, func() { kharej.old.Store(true) })
			w.heal()
			if err := r.hub.ForceRemovePair(r.ctx, old.ID); err != nil || len(r.hub.Pairs()) != 0 || !kharej.has(old.KharejTunnel) {
				t.Fatalf("%v %+v", err, r.hub.Pairs())
			}
			if replaced {
				kharej.replace(old.KharejTunnel, "tcp")
			}
			r.swap(b, func() { kharej.old.Store(false) })
			if !replaced {
				r.wait("the leftover to be removed", func() bool { return !kharej.has(old.KharejTunnel) })
				return
			}
			time.Sleep(300 * time.Millisecond)
			if !kharej.has(old.KharejTunnel) {
				t.Fatal("the owner's tunnel was removed")
			}
		})
	}
}
