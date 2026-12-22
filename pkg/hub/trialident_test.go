package hub_test

// Cleanup removes a tunnel only when it is provably one the hub's own test
// made, and only when no tunnel of the owner loses its encryption with it.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

func (e *trialExec) setLocal(ts ...control.TunnelStatus) {
	e.fakeExec.mu.Lock()
	e.local = ts
	e.fakeExec.mu.Unlock()
}

func (e *trialExec) breakStore(broken bool) {
	e.fakeExec.mu.Lock()
	e.storeBad, e.statusFail = broken, map[bool]int{true: 1 << 30}[broken]
	e.fakeExec.mu.Unlock()
}

// replace puts a tunnel of the owner in the place of a test tunnel: same name
// and method, another secret.
func (e *trialExec) replace(name, method string) {
	e.fakeExec.mu.Lock()
	delete(e.running, name)
	e.local = append(e.local, control.TunnelStatus{Name: name, Method: method, Peers: []string{"10.9.9.9"}})
	e.fakeExec.mu.Unlock()
}

// The names of test tunnels were never the hub's alone: a server's own panel
// accepts them.
func TestPreflightKeepsWhatItCannotProveToBeATest(t *testing.T) {
	r, iran, kharej := trialRig(t, newWorld())
	iran.setLocal(control.TunnelStatus{Name: "trial", Method: "tcp"}, control.TunnelStatus{Name: "tr-abcde", Method: "gre"},
		control.TunnelStatus{Name: "office", Method: "tcp"})
	kharej.setLocal(control.TunnelStatus{Name: "tr-0a6f05d", Method: "ws"})
	if err := r.hub.StartTrial(trialReq("wireguard")); err != nil {
		t.Fatal(err)
	}
	v := r.finished()
	if v.Error != "" || len(v.Results) != 1 || !v.Results[0].OK {
		t.Fatalf("%+v", v)
	}
	for _, name := range []string{"trial", "tr-abcde", "office"} {
		if !iran.has(name) {
			t.Errorf("%s was removed", name)
		}
	}
	if !kharej.has("tr-0a6f05d") {
		t.Error("tr-0a6f05d was removed")
	}
	notes := strings.Join(v.Notes, "\n")
	for _, want := range []string{"tehran", `"trial" (tcp)`, `"tr-abcde" (gre)`, "frankfurt", `"tr-0a6f05d" (ws)`} {
		if !strings.Contains(notes, want) {
			t.Errorf("not reported: %s in %q", want, notes)
		}
	}
	if strings.Contains(notes, "office") {
		t.Errorf("notes: %q", notes)
	}
}

// Removing a vti deletes the policies of an xfrm-ipsec tunnel to the same
// server. One made on the server itself is in no list of the hub.
func TestLeftoverWaitsForServerLocalIPsec(t *testing.T) {
	office := func(method, backup string, peers ...string) control.TunnelStatus {
		return control.TunnelStatus{Name: "office", Method: method, BackupMethod: backup, Peers: peers}
	}
	for _, route := range []string{"preflight", "reconnect"} {
		for name, c := range map[string]struct {
			side    string
			local   control.TunnelStatus
			unknown bool // the server cannot read its tunnels
			removed bool
		}{
			"primary on Kharej": {side: "kharej", local: office("xfrm-ipsec", "", "10.0.0.1")},
			"primary on Iran":   {side: "iran", local: office("xfrm-ipsec", "", "10.0.0.2")},
			"backup on Kharej":  {side: "kharej", local: office("wireguard", "xfrm-ipsec", "10.0.0.1")},
			"backup on Iran":    {side: "iran", local: office("wireguard", "xfrm-ipsec", "10.0.0.2")},
			"alternate address": {side: "kharej", local: office("xfrm-ipsec", "", "10.9.9.9", "10.0.0.1")},
			"unknown":           {side: "kharej", unknown: true},
			"to another server": {side: "kharej", local: office("xfrm-ipsec", "", "10.9.9.9"), removed: true},
			"harmless":          {side: "kharej", local: office("gre", "wireguard", "10.0.0.1"), removed: true},
		} {
			t.Run(route+"/"+name, func(t *testing.T) {
				sweep := time.Hour
				if route == "reconnect" {
					sweep = 50 * time.Millisecond
				}
				hub.SetTrialTimers(t, time.Second, sweep, 2*sweep)
				w := newWorld()
				r, iran, kharej := trialRig(t, w)
				old := leftoverOn(t, r, w, c.side, "vti")
				ex, tunnel, peer := kharej, old.KharejTunnel, "wireguard"
				if c.side == "iran" {
					ex, tunnel = iran, old.IranTunnel
				}
				if c.unknown {
					ex.breakStore(true)
				} else {
					ex.setLocal(c.local)
				}
				w.heal()
				clean := func() {
					if route == "reconnect" {
						time.Sleep(400 * time.Millisecond) // several sweeps
						return
					}
					if _, err := r.trial(trialReq(peer)); err != nil && !c.unknown {
						t.Fatal(err)
					}
				}
				clean()
				if ex.has(tunnel) == c.removed || !c.unknown && !ex.has("office") {
					t.Fatalf("still there: %v, office: %v", ex.has(tunnel), ex.has("office"))
				}
				if c.removed {
					return
				}
				p, ok := r.hub.Pair(old.ID)
				if !ok || !p.Trial || !c.unknown && !strings.Contains(p.LastError, "office") {
					t.Fatalf("not kept for later: %+v", p)
				}
				ex.setLocal() // the owner solves it
				ex.breakStore(false)
				if route == "reconnect" {
					r.wait("the leftover to be removed", func() bool { return len(r.hub.Pairs()) == 0 })
				} else {
					clean()
				}
				if ex.has(tunnel) || len(r.hub.Pairs()) != 0 {
					t.Fatalf("not removed after all: %+v", r.hub.Pairs())
				}
			})
		}
	}
}

// The owner made a tunnel with the name of a test tunnel after that one was
// gone, or removed that one himself.
func TestCleanupKeepsASameNameReplacement(t *testing.T) {
	for _, route := range []string{"preflight", "reconnect"} {
		t.Run(route, func(t *testing.T) {
			sweep := time.Hour
			if route == "reconnect" {
				sweep = 50 * time.Millisecond
			}
			hub.SetTrialTimers(t, time.Second, sweep, 2*sweep)
			w := newWorld()
			r, iran, kharej := trialRig(t, w)
			old := leftoverOn(t, r, w, "kharej", "tcp")
			gone := iran.created[0].Name // removed there, still in the hub's list of names
			iran.replace(gone, "tcp")
			kharej.replace(old.KharejTunnel, "tcp")
			w.heal()
			a, _ := r.nodeIDs()
			if route == "reconnect" {
				r.hub.DropNodeForTest(a)
				r.wait("the leftover to be forgotten", func() bool { return len(r.hub.Pairs()) == 0 })
				time.Sleep(400 * time.Millisecond)
			} else if _, err := r.trial(trialReq("wireguard")); err != nil {
				t.Fatal(err)
			}
			if !iran.has(gone) || !kharej.has(old.KharejTunnel) {
				t.Fatalf("the owner's tunnel was removed: iran %v, kharej %v", iran.removed, kharej.removed)
			}
			if ps := r.hub.Pairs(); len(ps) != 0 {
				t.Errorf("the hub still waits for its test tunnel: %+v", ps)
			}
		})
	}
}

// takenExec has a tunnel of the owner with whatever name a test picks.
type takenExec struct{ *trialExec }

func (e takenExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	e.setLocal(control.TunnelStatus{Name: tc.Name, Method: tc.Method, Peers: []string{tc.RemoteIP}})
	return control.TunnelResult{}, fmt.Errorf("a tunnel named %q already exists", tc.Name)
}

func TestFailedCreateKeepsTheTunnelThatHadTheName(t *testing.T) {
	for _, old := range []bool{false, true} {
		t.Run(fmt.Sprintf("older server %v", old), func(t *testing.T) {
			w := newWorld()
			r := newRig(t)
			iran := takenExec{&trialExec{fakeExec: newExec("iran"), w: w, cores: 16}}
			iran.old.Store(old)
			r.join("tehran", "10.0.0.1", iran)
			r.join("frankfurt", "10.0.0.2", &trialExec{fakeExec: newExec("kharej"), w: w, cores: 16})
			got, err := r.trial(trialReq("tcp"))
			if err != nil || len(got) != 1 || got[0].OK || got[0].Leftover {
				t.Fatalf("%v %+v", err, got)
			}
			if len(iran.local) != 1 || len(r.hub.Pairs()) != 0 {
				t.Fatalf("removed %v, pairs %+v", iran.removed, r.hub.Pairs())
			}
		})
	}
}

// The owner sets IPsec up on a server while a vti is being tested.
func TestActiveTestWaitsForServerLocalIPsec(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, 50*time.Millisecond, 100*time.Millisecond)
	w := newWorld()
	r, _, kharej := trialRig(t, w)
	w.onSpeed = func(string) {
		kharej.setLocal(control.TunnelStatus{Name: "office", Method: "xfrm-ipsec", Peers: []string{"10.0.0.1"}})
	}
	got, err := r.trial(trialReq("vti"))
	if err == nil || !strings.Contains(err.Error(), "office") || len(got) != 1 || !got[0].Leftover {
		t.Fatalf("%v %+v", err, got)
	}
	time.Sleep(300 * time.Millisecond)
	if ps := r.hub.Pairs(); len(ps) != 1 || !kharej.has(ps[0].KharejTunnel) {
		t.Fatalf("%+v, removed %v", ps, kharej.removed)
	}
	kharej.setLocal()
	r.wait("the test tunnel to be removed", func() bool { return len(r.hub.Pairs()) == 0 })
	w.check(t)
}

// Deleting or taking over a leftover removes it as well, so it waits too.
func TestOwnersRemovalOfALeftoverWaitsForServerLocalIPsec(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, time.Hour, time.Hour)
	w := newWorld()
	r, _, kharej := trialRig(t, w)
	old := leftoverOn(t, r, w, "kharej", "vti")
	w.heal()
	kharej.setLocal(control.TunnelStatus{Name: "office", Method: "wireguard", BackupMethod: "xfrm-ipsec", Peers: []string{"10.0.0.1"}})
	spec := old.PairSpec
	spec.Name, spec.Method = "mine", "tcp"
	for i, f := range []func() error{
		func() error { return r.hub.RemovePair(r.ctx, old.ID) },
		func() error { _, err := r.hub.EditPair(r.ctx, old.ID, spec); return err },
		func() error { _, err := r.hub.Deploy(r.ctx, old.ID); return err },
		func() error { return r.hub.RemovePair(r.ctx, old.ID) }, // it is the owner's by now
	} {
		if err := f(); err == nil || !strings.Contains(err.Error(), "office") || !kharej.has(old.KharejTunnel) {
			t.Fatalf("%d: %v, removed %v", i, err, kharej.removed)
		}
	}
	kharej.setLocal()
	if err := r.hub.RemovePair(r.ctx, old.ID); err != nil || kharej.has(old.KharejTunnel) {
		t.Fatalf("%v", err)
	}
}

// Starting or stopping a vti deletes those policies just like removing it.
func TestLeftoverVTIIsNotStartedOrStopped(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, time.Hour, time.Hour)
	w := newWorld()
	r, _, _ := trialRig(t, w)
	busy := errors.New("tunnel service is still active")
	w.removeErr["iranvti"], w.removeErr["kharejvti"] = busy, busy
	if _, err := r.trial(trialReq("vti")); err == nil {
		t.Fatal("no leftover")
	}
	id := r.hub.Pairs()[0].ID
	for _, f := range []func(context.Context, string) (hub.Pair, error){r.hub.StopPair, r.hub.StartPair} {
		if _, err := f(r.ctx, id); err == nil || !strings.Contains(err.Error(), "delete it") {
			t.Fatalf("err = %v", err)
		}
	}
}

// leftoverOn makes a test tunnel that could not be removed from one server.
func leftoverOn(t *testing.T, r *rig, w *world, side, method string) hub.Pair {
	t.Helper()
	w.mu.Lock()
	w.removeErr[side+method] = errors.New("tunnel service is still active")
	w.mu.Unlock()
	if _, err := r.trial(trialReq(method)); err == nil {
		t.Fatal("no leftover")
	}
	ps := r.hub.Pairs()
	if len(ps) != 1 || !ps[0].Trial || (ps[0].IranTunnel == "") == (side == "iran") {
		t.Fatalf("%+v", ps)
	}
	return ps[0]
}

// A tunnel the owner took into a group stays his, even after the hub was told
// to forget it.
func TestAdoptedTestTunnelIsNeverALostOne(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, 50*time.Millisecond, 100*time.Millisecond)
	w := newWorld()
	r, _, kharej := trialRig(t, w)
	old := leftoverOn(t, r, w, "kharej", "tcp")
	g, err := r.hub.PutGroup("", hub.GroupSpec{Name: "g", Iran: old.Iran, Port: 9000, Members: []hub.GroupMemberSpec{{Pair: old.ID, Target: 443}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.hub.RemoveGroup(r.ctx, g.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := r.hub.ForceRemovePair(r.ctx, old.ID); err != nil || !kharej.has(old.KharejTunnel) {
		t.Fatalf("%v, removed %v", err, kharej.removed)
	}
	w.heal()
	_, b := r.nodeIDs()
	r.hub.DropNodeForTest(b)
	time.Sleep(1500 * time.Millisecond) // it reconnects and is swept
	if _, err := r.trial(trialReq("wireguard")); err != nil {
		t.Fatal(err)
	}
	if !kharej.has(old.KharejTunnel) {
		t.Fatal("the owner's tunnel was removed")
	}
}

// Servers before this version cannot check. A running test may still clean up
// after itself; later only the owner can say that a tunnel is not needed.
func TestOlderServerCleanup(t *testing.T) {
	setup := func(t *testing.T, sweep time.Duration) (*rig, *world, *trialExec) {
		hub.SetTrialTimers(t, time.Second, sweep, 2*sweep)
		w := newWorld()
		r, iran, kharej := trialRig(t, w)
		iran.old.Store(true)
		kharej.old.Store(true)
		return r, w, kharej
	}
	t.Run("a test cleans up", func(t *testing.T) {
		r, w, kharej := setup(t, time.Hour)
		kharej.setLocal(control.TunnelStatus{Name: "office", Method: "tcp"})
		got, err := r.trial(trialReq("vti", "tcp", "gre"))
		if err != nil || len(got) != 3 || !got[0].OK || !got[1].OK || !got[2].OK || len(r.hub.Pairs()) != 0 {
			t.Fatalf("%v %+v", err, got)
		}
		w.check(t)
	})
	t.Run("a leftover waits for the owner", func(t *testing.T) {
		r, w, kharej := setup(t, 50*time.Millisecond)
		old := leftoverOn(t, r, w, "kharej", "tcp")
		w.heal()
		time.Sleep(400 * time.Millisecond)
		p, ok := r.hub.Pair(old.ID)
		if !ok || !kharej.has(old.KharejTunnel) || !strings.Contains(p.LastError, "cannot prove") {
			t.Fatalf("%+v, removed %v", p, kharej.removed)
		}
		if err := r.hub.RemovePair(r.ctx, old.ID); err != nil || kharej.has(old.KharejTunnel) {
			t.Fatalf("the owner cannot remove it: %v", err)
		}
	})
	// It does not say whether a tunnel has xfrm-ipsec as its backup.
	t.Run("hidden backup", func(t *testing.T) {
		r, w, kharej := setup(t, time.Hour)
		w.onSpeed = func(string) { kharej.setLocal(control.TunnelStatus{Name: "office", Method: "wireguard"}) }
		if _, err := r.trial(trialReq("vti")); err == nil || !strings.Contains(err.Error(), "office") {
			t.Fatalf("err = %v", err)
		}
		p := r.hub.Pairs()[0]
		if err := r.hub.RemovePair(r.ctx, p.ID); err == nil || !strings.Contains(err.Error(), "office") || !kharej.has(p.KharejTunnel) {
			t.Fatalf("%v, removed %v", err, kharej.removed)
		}
		kharej.setLocal()
		if err := r.hub.RemovePair(r.ctx, p.ID); err != nil || kharej.has(p.KharejTunnel) {
			t.Fatal(err)
		}
	})
	t.Run("replaced during the test", func(t *testing.T) {
		r, w, kharej := setup(t, time.Hour)
		w.onSpeed = func(string) { kharej.replace(kharej.imported[0].Name, "ws") }
		if _, err := r.trial(trialReq("tcp")); err != nil || !kharej.has(kharej.imported[0].Name) {
			t.Fatalf("%v, removed %v", err, kharej.removed)
		}
	})
}

// Kharej already has a tunnel with the name of a new test: an import used to
// replace it if it went to the same server.
type takenImport struct{ *trialExec }

func (e takenImport) Status(name string) ([]control.TunnelStatus, error) {
	for _, p := range e.pairs() {
		e.setLocal(control.TunnelStatus{Name: p.Name, Method: "gre", Peers: []string{"10.0.0.1"}})
	}
	return e.trialExec.Status(name)
}

func (e takenImport) Import(p control.ImportPayload) (control.TunnelResult, error) {
	if !p.Fresh {
		e.setLocal()
		return e.trialExec.Import(p)
	}
	tc, _ := catalog.DecodeSetupLink(p.Link)
	e.setLocal(control.TunnelStatus{Name: tc.Name, Method: "gre", Peers: []string{"10.0.0.1"}})
	return control.TunnelResult{}, fmt.Errorf("a tunnel named %q already exists", tc.Name)
}

var pairsOf func() []hub.Pair

func (e takenImport) pairs() []hub.Pair {
	if pairsOf == nil || !e.old.Load() {
		return nil
	}
	return pairsOf()
}

func TestImportKeepsTheTunnelThatHadTheName(t *testing.T) {
	for _, old := range []bool{false, true} {
		t.Run(fmt.Sprintf("older server %v", old), func(t *testing.T) {
			w := newWorld()
			r := newRig(t)
			pairsOf = r.hub.Pairs
			kharej := takenImport{&trialExec{fakeExec: newExec("kharej"), w: w, cores: 16}}
			kharej.old.Store(old)
			iran := &trialExec{fakeExec: newExec("iran"), w: w, cores: 16}
			r.join("tehran", "10.0.0.1", iran)
			r.join("frankfurt", "10.0.0.2", kharej)
			got, err := r.trial(trialReq("tcp"))
			if err != nil || len(got) != 1 || got[0].OK || got[0].Leftover || !strings.Contains(got[0].Error, "already") {
				t.Fatalf("%v %+v", err, got)
			}
			if len(kharej.local) != 1 || len(kharej.imported) != 0 || len(iran.running) != 0 || len(r.hub.Pairs()) != 0 {
				t.Fatalf("local %v, imported %v, iran %v, pairs %+v", kharej.local, kharej.imported, iran.running, r.hub.Pairs())
			}
		})
	}
}

// A leftover recorded before test tunnels had an identity: the hub reports it
// and leaves it to the owner.
func TestLeftoverWithoutIdentityWaitsForTheOwner(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, 50*time.Millisecond, 100*time.Millisecond)
	w := newWorld()
	r, _, kharej := trialRig(t, w)
	old := leftoverOn(t, r, w, "kharej", "tcp")
	r.hub.DropTestID(old.ID)
	w.heal()
	time.Sleep(300 * time.Millisecond)
	if err := r.hub.StartTrial(trialReq("wireguard")); err != nil {
		t.Fatal(err)
	}
	v := r.finished()
	if v.Error != "" || !strings.Contains(strings.Join(v.Notes, "\n"), "cannot prove") || !kharej.has(old.KharejTunnel) {
		t.Fatalf("%+v, removed %v", v, kharej.removed)
	}
	if err := r.hub.RemovePair(r.ctx, old.ID); err != nil || kharej.has(old.KharejTunnel) {
		t.Fatalf("the owner cannot remove it: %v", err)
	}
}
