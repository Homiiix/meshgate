package hub_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
	"meshgate/pkg/node"
)

// editRig is two servers with one working tunnel "web" forwarding 443.
type editRig struct {
	*rig
	iranEx, kharejEx *portExec
	iran, kharej     string
	web              hub.Pair
}

func newEditRig(t *testing.T) *editRig {
	t.Helper()
	t.Cleanup(hub.SetTestWindow(300 * time.Millisecond))
	e := &editRig{rig: newRig(t), iranEx: newPortExec("iran"), kharejEx: newPortExec("kharej")}
	e.iran = e.join("tehran", "10.0.0.1", e.iranEx)
	e.kharej = e.join("frankfurt", "10.0.0.2", e.kharejEx)
	e.web = e.deploy("web", "gre", "443")
	return e
}

func (e *editRig) deploy(name, method string, ports ...string) hub.Pair {
	e.t.Helper()
	p, err := e.hub.PutPair(hub.PairSpec{Name: name, Iran: e.iran, Kharej: e.kharej, Method: method, Ports: ports})
	if err != nil {
		e.t.Fatal(err)
	}
	if p, err = e.hub.Deploy(e.ctx, p.ID); err != nil || p.State != hub.StateHealthy {
		e.t.Fatalf("deploy %s: %v %+v", name, err, p)
	}
	return p
}

// wantRunning checks that both servers run exactly these tunnels.
func (e *editRig) wantRunning(names ...string) {
	e.t.Helper()
	slices.Sort(names)
	for _, ex := range []*portExec{e.iranEx, e.kharejEx} {
		got := ex.names()
		slices.Sort(got)
		if !slices.Equal(got, names) {
			e.t.Fatalf("%s runs %v, want %v", ex.role, got, names)
		}
	}
}

// joinStoppable enrolls a server that the test can take offline for good.
func (r *rig) joinStoppable(name, ip string, ex node.Executor) (id string, stop func()) {
	r.t.Helper()
	tok, err := r.hub.NewJoinToken(time.Minute)
	if err != nil {
		r.t.Fatal(err)
	}
	dir := r.t.TempDir()
	ident, err := node.Join(r.ctx, tok, dir, name, ip)
	if err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(r.ctx)
	go node.Run(ctx, dir, ex)
	r.waitOnline(ident)
	return ident.Node, func() {
		cancel()
		r.waitState(ident.Node, false)
	}
}

func (r *rig) waitState(id string, online bool) {
	r.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		for _, n := range r.hub.Nodes() {
			if n.ID == id && n.Online == online {
				return
			}
		}
	}
	r.t.Fatalf("server %s: online never became %v", id, online)
}

// The server refuses the new settings (here a tunnel the hub does not manage
// holds the port): the old tunnel must come back, and the owner must read why.
func TestEditRefusedByAServerRestoresTheOldTunnel(t *testing.T) {
	e := newEditRig(t)
	e.iranEx.seed("manual", "8443")
	s := e.web.PairSpec
	s.Ports = []string{"8443"}
	p, err := e.hub.EditPair(e.ctx, e.web.ID, s)
	if err == nil || !strings.Contains(err.Error(), "edit not applied") || !strings.Contains(err.Error(), "8443") {
		t.Fatalf("err = %v", err)
	}
	if p.State != hub.StateHealthy || !slices.Equal(p.Ports, []string{"443"}) || p.LastError != err.Error() {
		t.Fatalf("the old settings must run again and say why: %+v", p)
	}
	if got := e.iranEx.names(); !slices.Contains(got, "web") || !slices.Contains(got, "manual") {
		t.Fatalf("iran runs %v", got)
	}
	if got := e.kharejEx.names(); !slices.Equal(got, []string{"web"}) {
		t.Fatalf("kharej runs %v", got)
	}
	// The dashboard shows that text itself, not a hint about the cause alone.
	c := e.client()
	if err := e.hub.SetPassword(pw); err != nil {
		t.Fatal(err)
	}
	c.login(pw)
	_, st := c.do("GET", "/api/state", nil, nil)
	view := st["pairs"].([]any)[0].(map[string]any)
	if h, ok := view["hint"]; ok {
		t.Fatalf("hint %q hides the edit result", h)
	}
}

// deadMethodExec's tunnels of one method never pass traffic.
type deadMethodExec struct {
	*portExec
	dead   string
	mu     sync.Mutex
	method map[string]string
}

func (d *deadMethodExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	d.mu.Lock()
	if d.method == nil {
		d.method = map[string]string{}
	}
	d.method[tc.Name] = tc.Method
	d.mu.Unlock()
	return d.portExec.Create(tc)
}

func (d *deadMethodExec) Test(ctx context.Context, name string) (control.TestResult, error) {
	d.mu.Lock()
	dead := d.method[name] == d.dead
	d.mu.Unlock()
	if dead {
		return control.TestResult{Name: name, Detail: "peer not reachable through the tunnel yet"}, nil
	}
	return d.portExec.Test(ctx, name)
}

// A new method that is filtered on this path must not replace a tunnel that
// worked.
func TestEditToAMethodThatPassesNoTrafficRestoresTheOldTunnel(t *testing.T) {
	defer hub.SetTestWindow(300 * time.Millisecond)()
	r := newRig(t)
	iranEx, kharejEx := &deadMethodExec{portExec: newPortExec("iran"), dead: "ipip"}, newPortExec("kharej")
	iran, kharej := r.join("tehran", "10.0.0.1", iranEx), r.join("frankfurt", "10.0.0.2", kharejEx)
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"}})
	if _, err := r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	s := p.PairSpec
	s.Method = "ipip"
	q, err := r.hub.EditPair(r.ctx, p.ID, s)
	if err == nil || !strings.Contains(err.Error(), "edit not applied") || !strings.Contains(err.Error(), "end-to-end probe failed") {
		t.Fatalf("err = %v", err)
	}
	if q.State != hub.StateHealthy || q.Method != "gre" || q.IranTunnel == "" || q.KharejTunnel == "" {
		t.Fatalf("old tunnel not restored: %+v", q)
	}
}

// A tunnel that did not work before is not brought back: the owner is trying
// settings, and the new ones stay for the next change.
func TestEditOfABrokenTunnelKeepsTheNewSettings(t *testing.T) {
	defer hub.SetTestWindow(300 * time.Millisecond)()
	r := newRig(t)
	iranEx := &deadMethodExec{portExec: newPortExec("iran"), dead: "gre"}
	iran, kharej := r.join("tehran", "10.0.0.1", iranEx), r.join("frankfurt", "10.0.0.2", newPortExec("kharej"))
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"}})
	if _, err := r.hub.Deploy(r.ctx, p.ID); err == nil {
		t.Fatal("the first tunnel must not work in this test")
	}
	s := p.PairSpec
	s.Ports = []string{"444"}
	q, err := r.hub.EditPair(r.ctx, p.ID, s)
	if err == nil || strings.Contains(err.Error(), "edit not applied") || !slices.Equal(q.Ports, []string{"444"}) || q.State != hub.StateDegraded {
		t.Fatalf("err=%v pair=%+v", err, q)
	}
}

// When a server cannot say whether the new tunnel works, it is not undone.
type testFailsExec struct {
	*portExec
	mu   sync.Mutex
	fail bool
}

func (f *testFailsExec) Test(ctx context.Context, name string) (control.TestResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return control.TestResult{}, errors.New("ping: command not found")
	}
	return f.portExec.Test(ctx, name)
}

func TestEditIsKeptWhenItsTestCouldNotRun(t *testing.T) {
	defer hub.SetTestWindow(300 * time.Millisecond)()
	r := newRig(t)
	iranEx := &testFailsExec{portExec: newPortExec("iran")}
	iran, kharej := r.join("tehran", "10.0.0.1", iranEx), r.join("frankfurt", "10.0.0.2", newPortExec("kharej"))
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"}})
	if _, err := r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	iranEx.mu.Lock()
	iranEx.fail = true
	iranEx.mu.Unlock()
	s := p.PairSpec
	s.Ports = []string{"444"}
	q, err := r.hub.EditPair(r.ctx, p.ID, s)
	if err == nil || strings.Contains(err.Error(), "edit not applied") || !slices.Equal(q.Ports, []string{"444"}) || q.IranTunnel == "" {
		t.Fatalf("err=%v pair=%+v", err, q)
	}
}

// A port another tunnel of this hub forwards is refused before anything is
// touched, with the reason in the dashboard's answer.
func TestEditToAPortOfAnotherTunnelIsRefusedUpFront(t *testing.T) {
	e := newEditRig(t)
	e.deploy("api", "gre", "8443=80")
	s := e.web.PairSpec
	s.Ports = []string{" 8443 = 443"}
	c := e.client()
	if err := e.hub.SetPassword(pw); err != nil {
		t.Fatal(err)
	}
	c.login(pw)
	code, out := c.do("PUT", "/api/pairs/"+e.web.ID, s, nil)
	if msg, _ := out["error"].(string); code != 400 || !strings.Contains(msg, "8443") || !strings.Contains(msg, `"api"`) {
		t.Fatalf("PUT = %d %v", code, out)
	}
	if _, err := e.hub.EditPair(e.ctx, e.web.ID, s); err == nil {
		t.Fatal("edit accepted")
	}
	if p, _ := e.hub.Pair(e.web.ID); p.State != hub.StateHealthy || p.LastError != "" || !slices.Equal(p.Ports, []string{"443"}) {
		t.Fatalf("pair changed: %+v", p)
	}
	if len(e.iranEx.removed)+len(e.kharejEx.removed) != 0 {
		t.Fatalf("removed iran %v kharej %v", e.iranEx.removed, e.kharejEx.removed)
	}
	// A group member gives its own ports up, so they are free for others.
	tcp := e.deploy("grp", "tcp", "9000")
	if _, err := e.hub.PutGroup("", hub.GroupSpec{Name: "g", Iran: e.iran, Port: 9100, Members: []hub.GroupMemberSpec{{Pair: tcp.ID, Target: 443}}}); err != nil {
		t.Fatal(err)
	}
	s.Ports = []string{"9000"}
	if _, err := e.hub.EditPair(e.ctx, e.web.ID, s); err == nil || !strings.Contains(err.Error(), "edit not applied") {
		// The fake server still holds 9000, so it is the server that refuses.
		t.Fatalf("a grouped tunnel's port must be left to the server to judge: %v", err)
	}
}

// Changing a tunnel needs both servers. With one offline nothing may be
// removed from the other.
func TestChangesWithAServerOfflineTouchNothing(t *testing.T) {
	r := newRig(t)
	iranEx, kharejEx := newPortExec("iran"), newPortExec("kharej")
	iran := r.join("tehran", "10.0.0.1", iranEx)
	kharej, stop := r.joinStoppable("frankfurt", "10.0.0.2", kharejEx)
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "tcp", Ports: []string{"443"}})
	if _, err := r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	stop()
	if err := r.hub.SetPassword(pw); err != nil {
		t.Fatal(err)
	}
	c := r.client()
	c.login(pw)

	edit := p.PairSpec
	edit.Ports = []string{"444"}
	check := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "frankfurt is offline") {
			t.Fatalf("%s: err = %v", what, err)
		}
		q, _ := r.hub.Pair(p.ID)
		if q.State != hub.StateHealthy || q.BackupMethod != "" || !slices.Equal(q.Ports, []string{"443"}) || q.IranTunnel == "" || q.KharejTunnel == "" {
			t.Fatalf("%s changed the pair: %+v", what, q)
		}
		if got := iranEx.names(); !slices.Equal(got, []string{"web"}) {
			t.Fatalf("%s: iran runs %v", what, got)
		}
	}
	_, err := r.hub.EditPair(r.ctx, p.ID, edit)
	check("edit", err)
	_, err = r.hub.Deploy(r.ctx, p.ID)
	check("redeploy", err)
	_, err = r.hub.SetBackupMethod(r.ctx, p.ID, "wss")
	check("backup method", err)
	for _, q := range []struct {
		method, path string
		body         any
	}{
		{"PUT", "/api/pairs/" + p.ID, edit},
		{"POST", "/api/pairs/" + p.ID + "/deploy", nil},
		{"PUT", "/api/pairs/" + p.ID + "/backup", map[string]string{"backup_method": "wss"}},
	} {
		code, out := c.do(q.method, q.path, q.body, nil)
		msg, _ := out["error"].(string)
		if code < 400 {
			t.Fatalf("%s %s = %d %v, want the refusal at once", q.method, q.path, code, out)
		}
		check(q.method+" "+q.path, errors.New(msg))
	}
}

// One server refuses the removal after the other already did it: the tunnel is
// set up again, and the pair never claims a tunnel that is gone.
func TestEditRestoresWhenOnlyOneServerRemovedTheOldTunnel(t *testing.T) {
	e := newEditRig(t)
	e.kharejEx.removeFail = 1
	s := e.web.PairSpec
	s.Ports = []string{"444"}
	p, err := e.hub.EditPair(e.ctx, e.web.ID, s)
	if err == nil || !strings.Contains(err.Error(), "edit not applied") || p.State != hub.StateHealthy || !slices.Equal(p.Ports, []string{"443"}) {
		t.Fatalf("err=%v pair=%+v", err, p)
	}
	e.wantRunning("web")
}

// The connection to a server drops in the middle of an edit: the hub waits for
// it to come back and restores the old tunnel, leaving nothing behind.
func TestEditCutOffByALostConnectionRestoresTheOldTunnel(t *testing.T) {
	e := newEditRig(t)
	e.iranEx.pmu.Lock()
	e.iranEx.afterNew = func(string) { e.hub.DropNodeForTest(e.iran) }
	e.iranEx.pmu.Unlock()
	s := e.web.PairSpec
	s.Name, s.Ports = "web2", []string{"444"}
	p, err := e.hub.EditPair(e.ctx, e.web.ID, s)
	if err == nil || !strings.Contains(err.Error(), "connection to node lost") || p.State != hub.StateHealthy || p.Name != "web" || !slices.Equal(p.Ports, []string{"443"}) {
		t.Fatalf("err=%v pair=%+v", err, p)
	}
	e.wantRunning("web")
}

// If the server stays away, the pair keeps the old settings so one Redeploy
// brings the tunnel back.
func TestEditThatCannotBeRestoredKeepsTheOldSettings(t *testing.T) {
	defer hub.SetTrialReconnectWait(200 * time.Millisecond)()
	e := newEditRig(t)
	e.iranEx.pmu.Lock()
	e.iranEx.afterNew = func(string) { e.hub.DropNodeForTest(e.iran) }
	e.iranEx.pmu.Unlock()
	s := e.web.PairSpec
	s.Name, s.Ports = "web2", []string{"444"}
	p, err := e.hub.EditPair(e.ctx, e.web.ID, s)
	if err == nil || !strings.Contains(err.Error(), "could not be restored") || !strings.Contains(err.Error(), "tehran is offline") || p.State != hub.StateFailed {
		t.Fatalf("err=%v pair=%+v", err, p)
	}
	e.waitState(e.iran, true)
	if p, err = e.hub.Deploy(e.ctx, e.web.ID); err != nil || p.State != hub.StateHealthy || p.Name != "web" || !slices.Equal(p.Ports, []string{"443"}) {
		t.Fatalf("redeploy: %v %+v", err, p)
	}
	e.wantRunning("web")
}

// A changed method makes the old speed result meaningless; a restored tunnel
// keeps it.
func TestEditClearsTheOldSpeedResult(t *testing.T) {
	defer hub.SetTestWindow(300 * time.Millisecond)()
	r := newRig(t)
	iran := r.join("tehran", "10.0.0.1", &speedyExec{newExec("iran")})
	kharej := r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "gre"})
	if _, err := r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if q, err := r.hub.Test(r.ctx, p.ID); err != nil || q.Speed == nil {
		t.Fatalf("test: %v %+v", err, q)
	}
	s := p.PairSpec
	s.Method = "ipip"
	if q, err := r.hub.EditPair(r.ctx, p.ID, s); err != nil || q.Speed != nil {
		t.Fatalf("edited pair still shows the speed of the old method: %v %+v", err, q.Speed)
	}
}

type speedyExec struct{ *fakeExec }

func (s *speedyExec) Speed(context.Context, control.SpeedPayload) (control.SpeedResult, error) {
	return control.SpeedResult{UpMbps: 900, DownMbps: 800, Complete: true, Measured: true}, nil
}

// ------------------------------------------------------------ lost answers

// dropOn closes the node's hub connection while it handles one operation.
type dropOn struct {
	*portExec
	mu              sync.Mutex
	create, import_ func()
}

func (d *dropOn) take(f *func()) {
	d.mu.Lock()
	g := *f
	*f = nil
	d.mu.Unlock()
	if g != nil {
		g()
	}
}

func (d *dropOn) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	r, err := d.portExec.Create(tc)
	d.take(&d.create)
	return r, err
}

func (d *dropOn) Import(p control.ImportPayload) (control.TunnelResult, error) {
	r, err := d.portExec.Import(p)
	d.take(&d.import_)
	return r, err
}

// The answer to a create or an import is lost with the connection, so the
// server may have the tunnel. The pair must remember it: Redeploy works again,
// and Delete removes it instead of leaving a hidden tunnel on its port.
func TestLostAnswerDuringADeployLeavesNoHiddenTunnel(t *testing.T) {
	for _, side := range []string{"iran", "kharej"} {
		for _, then := range []string{"redeploy", "delete"} {
			t.Run(side+"/"+then, func(t *testing.T) {
				r := newRig(t)
				iranEx, kharejEx := &dropOn{portExec: newPortExec("iran")}, &dropOn{portExec: newPortExec("kharej")}
				iran, kharej := r.join("tehran", "10.0.0.1", iranEx), r.join("frankfurt", "10.0.0.2", kharejEx)
				dropped := iran
				if side == "iran" {
					iranEx.create = func() { r.hub.DropNodeForTest(iran) }
				} else {
					dropped = kharej
					kharejEx.import_ = func() { r.hub.DropNodeForTest(kharej) }
				}
				p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"}})
				if _, err := r.hub.Deploy(r.ctx, p.ID); err == nil || !strings.Contains(err.Error(), "connection to node lost") {
					t.Fatalf("deploy: %v", err)
				}
				r.waitState(dropped, true)
				want := []string{"web"}
				if then == "redeploy" {
					if q, err := r.hub.Deploy(r.ctx, p.ID); err != nil || q.State != hub.StateHealthy {
						t.Fatalf("redeploy: %v %+v", err, q)
					}
				} else {
					want = nil
					if err := r.hub.RemovePair(r.ctx, p.ID); err != nil {
						t.Fatalf("delete: %v", err)
					}
				}
				for _, ex := range []*dropOn{iranEx, kharejEx} {
					if got := ex.names(); !slices.Equal(got, want) {
						t.Fatalf("%s runs %v, want %v", ex.role, got, want)
					}
				}
			})
		}
	}
}

// The server already had its own tunnel of that name, set up without the hub.
// The hub cannot tell what the lost answer said, but that tunnel is not its to
// remove.
func TestLostAnswerNeverRemovesATunnelTheHubDidNotCreate(t *testing.T) {
	r := newRig(t)
	iranEx := &dropOn{portExec: newPortExec("iran")}
	iranEx.seed("web", "443")
	iran, kharej := r.join("tehran", "10.0.0.1", iranEx), r.join("frankfurt", "10.0.0.2", newPortExec("kharej"))
	iranEx.create = func() { r.hub.DropNodeForTest(iran) }
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"8080"}})
	if _, err := r.hub.Deploy(r.ctx, p.ID); err == nil {
		t.Fatal("deploy must fail")
	}
	r.waitState(iran, true)
	if err := r.hub.RemovePair(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if got := iranEx.names(); !slices.Equal(got, []string{"web"}) {
		t.Fatalf("the owner's own tunnel is gone: iran runs %v", got)
	}
}

// noSuchTunnel answers like a real server, which reports an unknown name as an
// error instead of an empty list.
type noSuchTunnel struct{ *portExec }

func (n noSuchTunnel) Status(name string) ([]control.TunnelStatus, error) {
	ts, err := n.portExec.Status(name)
	if err == nil && name != "" && len(ts) == 0 {
		return nil, fmt.Errorf("tunnel %q not found on this server", name)
	}
	return ts, err
}

func TestHasTunnel(t *testing.T) {
	r := newRig(t)
	ex := newPortExec("iran")
	ex.seed("web", "443")
	ex.seed("tr-0a6f0") // the name does not make it the hub's
	id, stop := r.joinStoppable("tehran", "10.0.0.1", noSuchTunnel{ex})
	for name, want := range map[string]bool{"web": true, "tr-0a6f0": true, "other": false} {
		if got, err := r.hub.HasTunnelForTest(r.ctx, id, name); err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", name, got, err, want)
		}
	}
	stop()
	if _, err := r.hub.HasTunnelForTest(r.ctx, id, "other"); err == nil {
		t.Error("a server that does not answer must be an error")
	}
}

// listsAll answers every status question with all of its tunnels.
type listsAll struct{ *portExec }

func (l listsAll) Status(string) ([]control.TunnelStatus, error) { return l.portExec.Status("") }

func TestHasTunnelLooksAtTheName(t *testing.T) {
	r := newRig(t)
	ex := newPortExec("iran")
	ex.seed("web", "443")
	id := r.join("tehran", "10.0.0.1", listsAll{ex})
	for name, want := range map[string]bool{"web": true, "other": false} {
		if got, err := r.hub.HasTunnelForTest(r.ctx, id, name); err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", name, got, err, want)
		}
	}
}
