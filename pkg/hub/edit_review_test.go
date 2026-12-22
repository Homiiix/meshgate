package hub_test

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/control"
	"meshgate/pkg/hub"
	"meshgate/pkg/node"
)

// A tunnel the owner created on a server by hand (not through the hub) whose
// name happens to be the word "trial". Running "find best method" on that
// server must not delete it: the hub removes only a tunnel that has the
// identity of one its own test made.
func TestTrialDoesNotRemoveAnOwnersTunnelNamedTrial(t *testing.T) {
	r := newRig(t)
	iranEx, kharejEx := newPortExec("iran"), newPortExec("kharej")
	r.join("tehran", "10.0.0.1", iranEx)
	r.join("frankfurt", "10.0.0.2", kharejEx)

	// The owner's own tunnel, made on the server without the hub.
	iranEx.seed("trial", "9999")
	kharejEx.seed("trial")

	got := runTrial(t, r, "gre")
	if len(got) != 1 || !got[0].OK {
		t.Fatalf("trial did not run: %+v", got)
	}
	for _, ex := range []*portExec{iranEx, kharejEx} {
		if !slices.Contains(ex.names(), "trial") {
			t.Fatalf("the trial deleted the owner's tunnel named %q on %s (server runs %v)", "trial", ex.role, ex.names())
		}
	}
}

// refuseImport is a Kharej server whose import always fails.
type refuseImport struct{ *portExec }

func (refuseImport) Import(control.ImportPayload) (control.TunnelResult, error) {
	return control.TunnelResult{}, errors.New("no space left on device")
}

// Moving a pair to another Iran/Kharej pair holds the old tunnel through the
// pair lock; when the new servers refuse, the old tunnel must be back on the
// old servers and nothing may remain on the new ones.
func TestEditMoveToNewServersRestoresOnTheOldOnes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		refuse string // which side of the new pair refuses
	}{{"new iran refuses the create", "iran"}, {"new kharej refuses the import", "kharej"}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEditRig(t)
			iran2Ex, kharej2Ex := newPortExec("iran2"), newPortExec("kharej2")
			var kharej2 node.Executor = kharej2Ex
			if tc.refuse == "iran" {
				iran2Ex.seed("manual", "443")
			} else {
				kharej2 = refuseImport{kharej2Ex}
			}
			iran2 := e.join("tehran2", "10.0.0.3", iran2Ex)
			kharej2id := e.join("frankfurt2", "10.0.0.4", kharej2)
			s := e.web.PairSpec
			s.Iran, s.Kharej = iran2, kharej2id
			p, err := e.hub.EditPair(e.ctx, e.web.ID, s)
			if err == nil {
				t.Fatalf("edit to a server that refuses must fail: %+v", p)
			}
			if p.State != hub.StateHealthy && p.State != hub.StateDegraded {
				t.Fatalf("pair state = %s (%s), want it restored", p.State, p.LastError)
			}
			if p.Iran != e.iran || p.Kharej != e.kharej {
				t.Fatalf("pair stayed on the new servers: %s/%s", p.Iran, p.Kharej)
			}
			if got := e.iranEx.names(); !slices.Contains(got, "web") {
				t.Fatalf("old iran runs %v, want web back", got)
			}
			if got := e.kharejEx.names(); !slices.Contains(got, "web") {
				t.Fatalf("old kharej runs %v, want web back", got)
			}
			for _, ex := range []*portExec{iran2Ex, kharej2Ex} {
				for _, n := range ex.names() {
					if n != "manual" {
						t.Fatalf("%s still runs newly created tunnel %q after the restore", ex.role, n)
					}
				}
			}
		})
	}
}

// A pair with a backup method that is edited and restored must keep it.
func TestEditRestoreKeepsTheBackupMethod(t *testing.T) {
	e := newEditRig(t)
	if _, err := e.hub.SetBackupMethod(e.ctx, e.web.ID, "ipip"); err != nil {
		t.Skipf("backup method not usable in this rig: %v", err)
	}
	p, ok := e.hub.Pair(e.web.ID)
	if !ok || p.BackupMethod != "ipip" {
		t.Fatalf("backup not set: %+v", p)
	}
	e.iranEx.seed("manual", "8443")
	s := p.PairSpec
	s.Ports = []string{"8443"}
	q, err := e.hub.EditPair(e.ctx, e.web.ID, s)
	if err == nil {
		t.Fatalf("edit to a port the server refuses must fail: %+v", q)
	}
	if q.BackupMethod != "ipip" {
		t.Fatalf("the restore lost the backup method: %+v", q.PairSpec)
	}
	if got := e.kharejEx.names(); !slices.Contains(got, "web") {
		t.Fatalf("kharej runs %v, want web back", got)
	}
}

// refuseOnce refuses one import, then works.
type refuseOnce struct {
	*portExec
	mu     sync.Mutex
	refuse bool
}

func (r *refuseOnce) Import(p control.ImportPayload) (control.TunnelResult, error) {
	r.mu.Lock()
	no := r.refuse
	r.refuse = false
	r.mu.Unlock()
	if no {
		return control.TunnelResult{}, errors.New("no space left on device")
	}
	return r.portExec.Import(p)
}

// A normal hub restart (an update, say) in the middle of an edit that fails:
// the hub finishes bringing the old tunnel back before it stops.
func TestHubShutdownWaitsForAnEditToBeUndone(t *testing.T) {
	t.Cleanup(hub.SetTestWindow(300 * time.Millisecond))
	r := newRig(t)
	iranEx, kharejEx := newPortExec("iran"), &refuseOnce{portExec: newPortExec("kharej")}
	iran, kharej := r.join("tehran", "10.0.0.1", iranEx), r.join("frankfurt", "10.0.0.2", kharejEx)
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"}})
	if _, err := r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	kharejEx.mu.Lock()
	kharejEx.refuse = true
	kharejEx.mu.Unlock()
	closed := make(chan struct{})
	iranEx.pmu.Lock()
	iranEx.afterNew = func(string) {
		go func() { r.hub.Close(); close(closed) }()
		time.Sleep(200 * time.Millisecond) // Close is waiting now
	}
	iranEx.pmu.Unlock()
	s := p.PairSpec
	s.Ports = []string{"444"}
	q, err := r.hub.EditPair(r.ctx, p.ID, s)
	if err == nil || !strings.Contains(err.Error(), "previous settings are running again") || q.State != hub.StateHealthy || !slices.Equal(q.Ports, []string{"443"}) {
		t.Fatalf("err=%v pair=%+v", err, q)
	}
	select {
	case <-closed:
	case <-time.After(20 * time.Second):
		t.Fatal("Close did not return")
	}
	if _, err := r.hub.EditPair(r.ctx, p.ID, s); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("edit accepted after Close: %v", err)
	}
	if q, _ := r.hub.Pair(p.ID); q.IranTunnel == "" || q.KharejTunnel == "" || !slices.Equal(q.Ports, []string{"443"}) {
		t.Fatalf("a refused edit changed the pair: %+v", q)
	}
}

// dropOnStatus loses the hub connection when it is asked about one tunnel.
type dropOnStatus struct {
	*portExec
	mu   sync.Mutex
	drop func()
}

func (d *dropOnStatus) Status(name string) ([]control.TunnelStatus, error) {
	d.mu.Lock()
	f := d.drop
	if name != "" {
		d.drop = nil
	}
	d.mu.Unlock()
	if name != "" && f != nil {
		f()
	}
	return d.portExec.Status(name)
}

// The hub asks a server whether it already has a tunnel of that name. Without
// an answer it could not tell its own tunnel from the owner's later, so it
// creates nothing, and the next deploy simply works.
func TestNothingIsCreatedWhileAServerDoesNotAnswer(t *testing.T) {
	for _, side := range []string{"iran", "kharej"} {
		t.Run(side, func(t *testing.T) {
			r := newRig(t)
			iranEx, kharejEx := &dropOnStatus{portExec: newPortExec("iran")}, &dropOnStatus{portExec: newPortExec("kharej")}
			iran, kharej := r.join("tehran", "10.0.0.1", iranEx), r.join("frankfurt", "10.0.0.2", kharejEx)
			ex, id := iranEx, iran
			if side == "kharej" {
				ex, id = kharejEx, kharej
			}
			ex.mu.Lock()
			ex.drop = func() { r.hub.DropNodeForTest(id) }
			ex.mu.Unlock()
			p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"}})
			q, err := r.hub.Deploy(r.ctx, p.ID)
			if err == nil || !strings.Contains(err.Error(), "connection to node lost") || q.State != hub.StateFailed {
				t.Fatalf("deploy: %v %+v", err, q)
			}
			if got := append(iranEx.names(), kharejEx.names()...); len(got) != 0 || q.IranTunnel+q.KharejTunnel != "" {
				t.Fatalf("servers run %v, pair %+v", got, q)
			}
			r.waitState(id, true)
			if q, err = r.hub.Deploy(r.ctx, p.ID); err != nil || q.State != hub.StateHealthy {
				t.Fatalf("redeploy: %v %+v", err, q)
			}
		})
	}
}

// An edit that is still waiting for another one when the hub shuts down starts
// nothing: it could outlast the time the shutdown waits.
func TestQueuedEditIsRefusedAtShutdown(t *testing.T) {
	e := newEditRig(t)
	first, second := e.web.PairSpec, e.web.PairSpec
	first.Ports, second.Ports = []string{"444"}, []string{"445"}
	queued, closed := make(chan error, 1), make(chan struct{})
	e.iranEx.pmu.Lock()
	e.iranEx.afterNew = func(string) {
		go func() { _, err := e.hub.EditPair(e.ctx, e.web.ID, second); queued <- err }()
		time.Sleep(150 * time.Millisecond) // it waits for the first edit now
		go func() { e.hub.Close(); close(closed) }()
		time.Sleep(150 * time.Millisecond)
	}
	e.iranEx.pmu.Unlock()
	if p, err := e.hub.EditPair(e.ctx, e.web.ID, first); err != nil || p.State != hub.StateHealthy {
		t.Fatalf("the running edit must finish: %v %+v", err, p)
	}
	if err := <-queued; err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("queued edit: %v", err)
	}
	<-closed
	if p, _ := e.hub.Pair(e.web.ID); p.State != hub.StateHealthy || !slices.Equal(p.Ports, []string{"444"}) || p.IranTunnel == "" || p.KharejTunnel == "" {
		t.Fatalf("pair = %+v", p)
	}
}
