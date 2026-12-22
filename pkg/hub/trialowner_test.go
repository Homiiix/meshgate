package hub_test

// A test must leave the owner's tunnels alone, whatever happens at the same
// time, and must clean up only what is its own.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

func (r *rig) nodeIDs() (iran, kharej string) {
	for _, n := range r.hub.Nodes() {
		switch n.Name {
		case "tehran":
			iran = n.ID
		case "frankfurt":
			kharej = n.ID
		}
	}
	return iran, kharej
}

// own deploys a tunnel of the owner.
func (r *rig) own(s hub.PairSpec) hub.Pair {
	r.t.Helper()
	p, err := r.hub.PutPair(s)
	if err == nil {
		p, err = r.hub.Deploy(r.ctx, p.ID)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return p
}

func byMethod(rs []hub.TrialResult) map[string]hub.TrialResult {
	out := map[string]hub.TrialResult{}
	for _, x := range rs {
		out[x.Method] = x
	}
	return out
}

// blockSpeed holds the first speed test until release is called.
func (w *world) blockSpeed() (reached chan string, release func()) {
	reached = make(chan string, 1)
	hold := make(chan struct{})
	var first, once sync.Once
	w.mu.Lock()
	w.onSpeed = func(m string) { first.Do(func() { reached <- m; <-hold }) }
	w.mu.Unlock()
	return reached, func() { once.Do(func() { close(hold) }) }
}

func reachedSpeed(t *testing.T, c chan string) string {
	t.Helper()
	select {
	case m := <-c:
		return m
	case <-time.After(10 * time.Second):
		t.Fatal("no speed test started")
		return ""
	}
}

// Setting up or removing xfrm-ipsec or vti deletes the policy that encrypts
// GRE between the two servers, and xfrm-ipsec captures all of it.
func TestTrialSkipsWhatDisturbsTheOwnersIPsec(t *testing.T) {
	for _, c := range []struct {
		name           string
		method, backup string
		reversed       bool
		skipped, tried []string
	}{
		{"xfrm-ipsec", "xfrm-ipsec", "", false, []string{"vti", "xfrm-ipsec", "gre", "eoip"}, []string{"ipip", "wireguard"}},
		{"reversed", "xfrm-ipsec", "", true, []string{"vti", "gre"}, []string{"ipip"}},
		{"as a backup", "wireguard", "xfrm-ipsec", false, []string{"vti", "gre"}, []string{"ipip"}},
		{"vti", "vti", "", false, []string{"xfrm-ipsec", "vti", "ipip", "gue-ipip"}, []string{"gre"}},
		{"IPIP", "ipip", "", false, []string{"vti"}, []string{"gre", "ipip"}},
		{"IPIP as a backup", "vxlan", "gue-ipip", false, []string{"vti"}, []string{"gre"}},
		{"GRE", "gretap", "", false, []string{"xfrm-ipsec"}, []string{"vti", "gre"}},
		{"GRE as a backup", "vxlan", "gre", false, []string{"xfrm-ipsec"}, []string{"vti"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, iran, kharej := trialRig(t, newWorld())
			a, b := r.nodeIDs()
			first := iran
			if c.reversed {
				a, b, first = b, a, kharej
			}
			p := r.own(hub.PairSpec{Name: "mine", Iran: a, Kharej: b, Method: c.method, BackupMethod: c.backup})
			got, err := r.trial(trialReq(append(slices.Clone(c.skipped), c.tried...)...))
			if err != nil {
				t.Fatal(err)
			}
			by := byMethod(got)
			for _, m := range c.skipped {
				if x := by[m]; x.OK || !strings.Contains(x.Error, "not tried") || !strings.Contains(x.Error, `"mine"`) {
					t.Errorf("%s: %+v", m, x)
				}
			}
			for _, m := range c.tried {
				if x := by[m]; !x.OK {
					t.Errorf("%s: %+v", m, x)
				}
			}
			made := iran.madeMethods()
			if first == iran {
				made = made[1:] // the owner's own
			}
			for _, m := range c.skipped {
				if slices.Contains(made, m) {
					t.Errorf("%s was created", m)
				}
			}
			if q, _ := r.hub.Pair(p.ID); !first.has(p.IranTunnel) || q.IranTunnel != p.IranTunnel || q.State != hub.StateHealthy {
				t.Errorf("the owner's tunnel changed: %+v", q)
			}
		})
	}
}

// Next to the owner's keyless ipip a second one is carried by GRE, which a
// tested xfrm-ipsec would capture: both are tried, but not together.
func TestTrialKeepsKeyedIPIPAndIPsecApart(t *testing.T) {
	w := newWorld()
	r, _, _ := trialRig(t, w)
	a, b := r.nodeIDs()
	r.own(hub.PairSpec{Name: "mine", Iran: a, Kharej: b, Method: "ipip"})
	got, err := r.trial(trialReq("xfrm-ipsec", "ipip"))
	if err != nil || len(got) != 2 || !got[0].OK || !got[1].OK {
		t.Fatalf("%v %+v", err, got)
	}
	if w.maxUp != 2 { // the owner's and one test tunnel
		t.Errorf("%d tunnels up at once, want 2", w.maxUp)
	}
}

// Tunnels made in a server's own panel are only in that server's list.
func TestTrialSkipsWhatDisturbsServerLocalTunnels(t *testing.T) {
	local := func(peers ...string) []control.TunnelStatus {
		return []control.TunnelStatus{{Name: "office", Method: "xfrm-ipsec", Role: "iran", Peers: peers}}
	}
	for name, c := range map[string]struct {
		iran, kharej []control.TunnelStatus
		statusFail   int
		tried        bool
	}{
		"on Iran":            {iran: local("10.0.0.2")},
		"on Kharej":          {kharej: local("10.0.0.1")},
		"alternate address":  {iran: local("10.9.9.9", "10.0.0.2")},
		"older server":       {iran: local()},
		"backup":             {iran: []control.TunnelStatus{{Name: "office", Method: "wireguard", BackupMethod: "xfrm-ipsec", Peers: []string{"10.0.0.2"}}}},
		"to another server":  {iran: local("10.9.9.9"), tried: true},
		"harmless":           {iran: []control.TunnelStatus{{Name: "office", Method: "vxlan", Peers: []string{"10.0.0.2"}}}, tried: true},
		"unknown to the hub": {statusFail: 1000},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			r, iran, kharej := trialRig(t, w)
			iran.local, kharej.local = c.iran, c.kharej
			req := trialReq("wireguard", "vti")
			req.Concurrency = 1
			w.onSpeed = func(string) { // the search for leftovers is over
				iran.fakeExec.mu.Lock()
				iran.statusFail = c.statusFail
				iran.fakeExec.mu.Unlock()
			}
			got, err := r.trial(req)
			if err != nil {
				t.Fatal(err)
			}
			if x := byMethod(got)["vti"]; x.OK != c.tried || !c.tried && !strings.Contains(x.Error, "not tried") {
				t.Errorf("%+v", x)
			}
			if slices.Contains(iran.madeMethods(), "vti") != c.tried {
				t.Errorf("created %v", iran.madeMethods())
			}
			iran.fakeExec.mu.Lock()
			iran.statusFail = 0
			iran.fakeExec.mu.Unlock()
			if len(c.iran) > 0 && !iran.has("office") || len(c.kharej) > 0 && !kharej.has("office") {
				t.Error("the local tunnel was removed")
			}
		})
	}
}

// A second IPIP is carried by GRE, whoever made the first one: a server-local
// xfrm-ipsec would capture it. A local vti receives any IPIP.
func TestTrialSkipsIPIPThatServerLocalIPsecWouldCapture(t *testing.T) {
	local := func(name, method string) control.TunnelStatus {
		return control.TunnelStatus{Name: name, Method: method, Role: "iran", Peers: []string{"10.0.0.2"}}
	}
	for name, c := range map[string]struct {
		local []control.TunnelStatus
		owner string // a tunnel of the hub
		tried bool
	}{
		"first IPIP":                 {local: []control.TunnelStatus{local("office", "xfrm-ipsec")}, tried: true},
		"second, first is local":     {local: []control.TunnelStatus{local("office", "xfrm-ipsec"), local("old", "ipip")}},
		"second, first is the hub's": {local: []control.TunnelStatus{local("office", "xfrm-ipsec")}, owner: "ipip"},
		"local vti":                  {local: []control.TunnelStatus{local("office", "vti")}},
	} {
		t.Run(name, func(t *testing.T) {
			r, iran, _ := trialRig(t, newWorld())
			if a, b := r.nodeIDs(); c.owner != "" {
				r.own(hub.PairSpec{Name: "mine", Iran: a, Kharej: b, Method: c.owner})
			}
			n := len(iran.madeMethods())
			iran.fakeExec.mu.Lock()
			iran.local = c.local
			iran.fakeExec.mu.Unlock()
			got, err := r.trial(trialReq("ipip"))
			if err != nil || len(got) != 1 {
				t.Fatalf("%v %+v", err, got)
			}
			if x := got[0]; x.OK != c.tried || !c.tried && !strings.Contains(x.Error, "not tried") {
				t.Errorf("%+v", x)
			}
			if made := len(iran.madeMethods()) > n; made != c.tried {
				t.Errorf("created: %v, want %v", made, c.tried)
			}
		})
	}
}

// A deploy the owner starts while a conflicting method is being tested waits
// for that one method, and later methods make way for it.
func TestDeployDuringATrialWaitsForConflictingMethods(t *testing.T) {
	w := newWorld()
	r, iran, _ := trialRig(t, w)
	a, b := r.nodeIDs()
	reached, release := w.blockSpeed()
	defer release()
	req := trialReq("vti", "gre", "ipip")
	req.Concurrency = 1
	if err := r.hub.StartTrial(req); err != nil {
		t.Fatal(err)
	}
	reachedSpeed(t, reached)
	free := r.own(hub.PairSpec{Name: "free", Iran: a, Kharej: b, Method: "wireguard"}) // does not wait
	p, err := r.hub.PutPair(hub.PairSpec{Name: "mine", Iran: a, Kharej: b, Method: "xfrm-ipsec"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := r.hub.Deploy(r.ctx, p.ID); done <- err }()
	time.Sleep(300 * time.Millisecond)
	if made := iran.madeMethods(); slices.Contains(made, "xfrm-ipsec") {
		t.Fatalf("deployed next to a tested vti: %v", made)
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the deploy never went on")
	}
	v := r.finished()
	for _, x := range v.Results {
		if x.OK == (x.Method == "gre") || x.Method == "gre" && !strings.Contains(x.Error, `"mine"`) {
			t.Errorf("%+v", x.TrialResult)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, s := range w.broken {
		if strings.Contains(s, " next to ") {
			t.Error(s)
		}
	}
	for _, id := range []string{p.ID, free.ID} {
		if q, _ := r.hub.Pair(id); q.State != hub.StateHealthy || !iran.has(q.IranTunnel) {
			t.Errorf("the owner's tunnel: %+v", q)
		}
	}
}

// The other order: the owner's deploy is under way, and neither server has told
// the hub about the new tunnel yet, when a test begins.
func TestTrialMakesWayForADeployUnderWay(t *testing.T) {
	w := newWorld()
	w.step = 700 * time.Millisecond
	r, iran, _ := trialRig(t, w)
	a, b := r.nodeIDs()
	p, err := r.hub.PutPair(hub.PairSpec{Name: "mine", Iran: a, Kharej: b, Method: "xfrm-ipsec"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := r.hub.Deploy(r.ctx, p.ID); done <- err }()
	r.wait("the deploy to begin", func() bool { q, _ := r.hub.Pair(p.ID); return q.State == hub.StateDeploying })
	if q, _ := r.hub.Pair(p.ID); q.IranTunnel != "" {
		t.Fatal("too late to test this")
	}
	got, err := r.trial(trialReq("vti", "gre"))
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %+v", err, got)
	}
	for _, x := range got {
		if x.OK || !strings.Contains(x.Error, "not tried") || !strings.Contains(x.Error, `"mine"`) {
			t.Errorf("%+v", x)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if made := iran.madeMethods(); !slices.Equal(made, []string{"xfrm-ipsec"}) || len(iran.removed) != 0 {
		t.Errorf("created %v, removed %v", made, iran.removed)
	}
}

// An edit that has to wait must not take the running tunnel down first, nor
// lose it when it gives up.
func TestEditDuringATrialKeepsTheTunnelWhileItWaits(t *testing.T) {
	w := newWorld()
	r, iran, _ := trialRig(t, w)
	a, b := r.nodeIDs()
	p := r.own(hub.PairSpec{Name: "mine", Iran: a, Kharej: b, Method: "wireguard"})
	reached, release := w.blockSpeed()
	defer release()
	if err := r.hub.StartTrial(trialReq("vti")); err != nil {
		t.Fatal(err)
	}
	reachedSpeed(t, reached)
	spec := p.PairSpec
	spec.Method = "xfrm-ipsec"
	ctx, cancel := context.WithTimeout(r.ctx, 300*time.Millisecond)
	defer cancel()
	q, err := r.hub.EditPair(ctx, p.ID, spec)
	if err == nil || !strings.Contains(err.Error(), "test") || q.Method != "wireguard" || q.State != hub.StateHealthy || q.LastError == "" || !iran.has(p.IranTunnel) {
		t.Fatalf("%v %+v", err, q)
	}
	ctx, cancel = context.WithTimeout(r.ctx, 300*time.Millisecond)
	defer cancel()
	q, err = r.hub.SetBackupMethod(ctx, p.ID, "xfrm-ipsec")
	if err == nil || q.BackupMethod != "" || !iran.has(p.IranTunnel) {
		t.Fatalf("backup: %v %+v", err, q)
	}
	time.AfterFunc(200*time.Millisecond, release)
	if q, err = r.hub.EditPair(r.ctx, p.ID, spec); err != nil || q.Method != "xfrm-ipsec" || q.State != hub.StateHealthy {
		t.Fatalf("%v %+v", err, q)
	}
	r.finished()
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, s := range w.broken {
		if strings.Contains(s, "vti") && strings.Contains(s, " next to ") {
			t.Error(s)
		}
	}
}

// The dashboard lists the tunnel being tested. Nothing may change it or take
// it over: the test removes it when it is done.
func TestActiveTestTunnelCannotBeTakenOver(t *testing.T) {
	w := newWorld()
	r, iran, kharej := trialRig(t, w)
	a, b := r.nodeIDs()
	reached, release := w.blockSpeed()
	defer release()
	if err := r.hub.StartTrial(trialReq("tcp", "ws", "udp")); err != nil {
		t.Fatal(err)
	}
	reachedSpeed(t, reached)
	r.wait("three test tunnels", func() bool { return w.count() == 3 })
	call := func(method, path string, body any) int {
		buf, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		r.hub.AdminHandler().ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewReader(buf)))
		return rec.Code
	}
	for _, p := range r.hub.Pairs() { // one in its speed test, two waiting
		path := "/api/pairs/" + p.ID
		spec := p.PairSpec
		spec.Name = "mine" + p.Method
		for what, code := range map[string]int{
			"edit":         call("PUT", path+"?wait=1", spec),
			"backup":       call("PUT", path+"/backup?wait=1", map[string]string{"backup_method": "wss"}),
			"deploy":       call("POST", path+"/deploy?wait=1", nil),
			"test":         call("POST", path+"/test?wait=1", nil),
			"start":        call("POST", path+"/start?wait=1", nil),
			"stop":         call("POST", path+"/stop?wait=1", nil),
			"remove":       call("DELETE", path, nil),
			"force remove": call("DELETE", path+"?force=1", nil),
			"group": call("POST", "/api/groups", hub.GroupSpec{Name: "g" + p.Method, Iran: a, Port: 9000,
				Members: []hub.GroupMemberSpec{{Pair: p.ID, Target: 443}}}),
		} {
			if code != http.StatusConflict && code != http.StatusBadRequest {
				t.Errorf("%s of the tested %s: status %d", what, p.Method, code)
			}
		}
		if _, err := r.hub.EditPair(r.ctx, p.ID, spec); err == nil {
			t.Errorf("%s was edited", p.Method)
		}
		if q, ok := r.hub.Pair(p.ID); !ok || q.Name != p.Name || !q.Trial {
			t.Errorf("%s changed: %+v", p.Method, q)
		}
	}
	release()
	v := r.finished()
	for _, x := range v.Results {
		if !x.OK {
			t.Errorf("%+v", x.TrialResult)
		}
	}
	w.check(t)
	if len(r.hub.Pairs()) != 0 || len(r.hub.Groups()) != 0 {
		t.Errorf("left: %+v %+v", r.hub.Pairs(), r.hub.Groups())
	}
	_, _, _ = iran, kharej, b
}

// leftover makes a test tunnel that could not be removed from Kharej. Nothing
// sweeps it unless the timers are short.
func leftover(t *testing.T, r *rig, w *world, method string) hub.Pair {
	t.Helper()
	w.mu.Lock()
	w.removeErr["kharej"+method] = errors.New("tunnel service is still active")
	w.mu.Unlock()
	if _, err := r.trial(trialReq(method)); err == nil {
		t.Fatal("no leftover")
	}
	ps := r.hub.Pairs()
	if len(ps) != 1 || !ps[0].Trial || ps[0].KharejTunnel == "" {
		t.Fatalf("%+v", ps)
	}
	return ps[0]
}

func (w *world) heal() { w.mu.Lock(); w.removeErr = map[string]error{}; w.mu.Unlock() }

// The owner may keep a leftover. From then on no cleanup may touch it, not
// even one that chose it before.
func TestAdoptedLeftoverIsTheOwners(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, time.Hour, time.Hour)
	w := newWorld()
	r, iran, kharej := trialRig(t, w)
	old := leftover(t, r, w, "tcp")
	w.heal()
	spec := old.PairSpec
	spec.Name = "mine"
	p, err := r.hub.EditPair(r.ctx, old.ID, spec)
	if err != nil || p.Trial {
		t.Fatalf("%v %+v", err, p)
	}
	if err := r.hub.RemoveTrialPair(old.ID); err != nil {
		t.Fatal(err)
	}
	if q, ok := r.hub.Pair(old.ID); !ok || q.State != hub.StateHealthy || !iran.has(p.IranTunnel) || !kharej.has(p.KharejTunnel) {
		t.Fatalf("a stale cleanup removed the owner's tunnel: %+v", q)
	}
	if _, err := r.trial(trialReq("ipip")); err != nil || !kharej.has(p.KharejTunnel) {
		t.Fatalf("a later test removed it: %v", err)
	}
}

func TestLeftoverInAGroupIsTheOwners(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, 50*time.Millisecond, 100*time.Millisecond)
	w := newWorld()
	r, _, kharej := trialRig(t, w)
	old := leftover(t, r, w, "tcp")
	g, err := r.hub.PutGroup("", hub.GroupSpec{Name: "g", Iran: old.Iran, Port: 9000, Members: []hub.GroupMemberSpec{{Pair: old.ID, Target: 443}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.hub.RemoveGroup(r.ctx, g.ID, true); err != nil {
		t.Fatal(err)
	}
	w.heal()
	time.Sleep(400 * time.Millisecond) // several sweeps
	if _, err := r.trial(trialReq("ipip")); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.hub.Pair(old.ID); !ok || !kharej.has(old.KharejTunnel) {
		t.Fatal("a tunnel the owner took into a group was removed after it left the group")
	}
}

// What the owner called "trial" on a server is not the hub's to remove when
// that server connects. A test tunnel that was created after all, when nobody
// waited for it anymore, is.
func TestReconnectRemovesOnlyTheHubsOwnTestTunnels(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, 50*time.Millisecond, 100*time.Millisecond)
	w := newWorld()
	r, iran, _ := trialRig(t, w)
	if _, err := r.trial(trialReq("gre")); err != nil {
		t.Fatal(err)
	}
	lost := iran.created[0].Name
	iran.fakeExec.mu.Lock()
	iran.local = []control.TunnelStatus{{Name: "trial", Method: "gre"}, {Name: "tr-abcde", Method: "tcp"}}
	iran.running[lost] = true // created after all, with the secret the hub gave it
	iran.statusFail = 2       // an unanswered question is asked again
	iran.fakeExec.mu.Unlock()
	a, _ := r.nodeIDs()
	r.hub.DropNodeForTest(a)
	r.wait("the lost test tunnel to be removed", func() bool { return !iran.has(lost) })
	time.Sleep(300 * time.Millisecond)
	if !iran.has("trial") || !iran.has("tr-abcde") {
		t.Fatalf("local tunnels were removed: %v", iran.removed)
	}
}

// Before a test, not knowing what runs on a server is not the same as nothing.
func TestTrialPreflightNeedsTheTunnelList(t *testing.T) {
	w := newWorld()
	r, iran, _ := trialRig(t, w)
	iran.local = []control.TunnelStatus{{Name: "tr-0a6f05d", Method: "gre"}}
	iran.statusFail = 1
	got, err := r.trial(trialReq("gre"))
	if err != nil || len(got) != 1 || !got[0].OK || !iran.has("tr-0a6f05d") {
		t.Fatalf("one failed question: %v %+v", err, got)
	}
	n := len(iran.created)
	iran.fakeExec.mu.Lock()
	iran.statusFail = 1000
	iran.fakeExec.mu.Unlock()
	got, err = r.trial(trialReq("gre"))
	if err == nil || !strings.Contains(err.Error(), "tehran") || len(got) != 0 || len(iran.created) != n {
		t.Fatalf("a test ran without knowing what is on the server: %v %+v", err, got)
	}
}

// Removing an IPsec test tunnel would take the owner's GRE encryption with it.
func TestPreflightDoesNotStripTheOwnersIPsec(t *testing.T) {
	w := newWorld()
	r, iran, _ := trialRig(t, w)
	iran.local = []control.TunnelStatus{{Name: "tr-0a6f05d", Method: "vti", Peers: []string{"10.0.0.2"}},
		{Name: "office", Method: "xfrm-ipsec", Peers: []string{"10.0.0.2"}}}
	got, err := r.trial(trialReq("wireguard", "gre"))
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %+v", err, got)
	}
	if by := byMethod(got); !by["wireguard"].OK || by["gre"].OK || !iran.has("tr-0a6f05d") {
		t.Fatalf("%+v, removed %v", got, iran.removed)
	}
}

// A leftover that still cannot be removed blocks what it would disturb, and
// nothing else.
func TestUnresolvedLeftoverQuarantinesItsConflicts(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, time.Hour, time.Hour)
	w := newWorld()
	r, iran, _ := trialRig(t, w)
	leftover(t, r, w, "ipip")
	n := len(iran.created)
	if err := r.hub.StartTrial(trialReq("gue-ipip", "waterwall", "gre")); err != nil {
		t.Fatal(err)
	}
	v := r.finished()
	if v.Error != "" || len(v.Results) != 3 {
		t.Fatalf("%+v", v)
	}
	for _, x := range v.Results {
		if x.OK != (x.Method == "gre") || !x.OK && !strings.Contains(x.Error, "not tried") {
			t.Errorf("%+v", x.TrialResult)
		}
	}
	if made := iran.madeMethods()[n:]; !slices.Equal(made, []string{"gre"}) {
		t.Errorf("created %v", made)
	}
	if !strings.Contains(strings.Join(v.Notes, "\n"), "could not be removed") {
		t.Errorf("notes: %v", v.Notes)
	}
}

// A server that comes back older in the middle of a test: tunnels that wait
// for their speed test are not measured, no new method starts, and the test
// says why. That server keeps its ends until it is updated.
func TestTrialStopsWhenAServerIsDowngraded(t *testing.T) {
	for _, side := range []string{"iran", "kharej"} {
		t.Run(side, func(t *testing.T) {
			hub.SetTrialTimers(t, time.Second, 50*time.Millisecond, 100*time.Millisecond)
			w := newWorld()
			r, iran, kharej := trialRig(t, w)
			id, other := r.nodeIDs()
			ex := iran
			if side == "kharej" {
				id, ex = other, kharej
			}
			var once sync.Once
			w.onSpeed = func(string) {
				once.Do(func() {
					ex.old.Store(true)
					r.hub.DropNodeForTest(id)
					r.wait("the server to leave", func() bool { return !r.online(id) })
				})
			}
			req := trialReq("gre", "ipip", "tcp", "vxlan", "ws", "udp")
			req.Concurrency = 4
			got, err := r.trial(req)
			if err == nil || !strings.Contains(err.Error(), updateAll) {
				t.Fatalf("err = %v", err)
			}
			if len(got) != 4 || len(w.speeds) != 1 {
				t.Errorf("%d results, %d speed tests, want 4 and 1", len(got), len(w.speeds))
			}
			silent := 0
			for _, x := range got {
				if x.Speed == nil || !x.Speed.Measured && x.Speed.Error == "" {
					t.Errorf("no word about its speed: %+v", x)
				} else if !x.Speed.Measured {
					silent++
				}
			}
			if silent < 3 {
				t.Errorf("%d methods not measured, want the 3 that waited", silent)
			}
			if ps := r.hub.Pairs(); len(ps) != 4 || len(ex.removals()) != 0 {
				t.Errorf("removed %v, left: %+v", ex.removals(), ps)
			}
			r.swap(id, func() { ex.old.Store(false) })
			r.wait("the leftovers to be removed", func() bool { return len(r.hub.Pairs()) == 0 })
			w.check(t)
		})
	}
}

func (r *rig) online(id string) bool {
	for _, n := range r.hub.Nodes() {
		if n.ID == id {
			return n.Online
		}
	}
	return false
}

// After a reconnect a waiting tunnel is probed again; if it does not answer
// anymore it is not measured and did not work.
func TestTrialFailsAMethodWhoseSecondProbeFails(t *testing.T) {
	w := newWorld()
	r, iran, _ := trialRig(t, w)
	id, _ := r.nodeIDs()
	var once sync.Once
	w.onSpeed = func(string) {
		once.Do(func() { iran.probeBad.Store(true); r.hub.DropNodeForTest(id) })
	}
	req := trialReq("gre", "ipip")
	req.PerTry = 1
	got, err := r.trial(req)
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %+v", err, got)
	}
	slices.SortFunc(got, func(a, b hub.TrialResult) int { return strings.Compare(a.Error, b.Error) })
	if x := got[1]; !got[0].OK || x.OK || x.Speed != nil || !strings.Contains(x.Error, "reconnect") || len(w.speeds) != 1 {
		t.Fatalf("%+v, %d speed tests", got, len(w.speeds))
	}
}
