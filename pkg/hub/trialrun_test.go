package hub_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// failMethodExec refuses to create one method.
type failMethodExec struct {
	*fakeExec
	method string
}

func (f *failMethodExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	if tc.Method == f.method {
		return control.TunnelResult{}, errors.New("peer not reachable")
	}
	return f.fakeExec.Create(tc)
}

// world is what both servers of a trial share: which test tunnels are up, what
// is going on right now, and every rule that was broken.
type world struct {
	mu       sync.Mutex
	up       map[string]string // tunnel -> method, from its create to its last removal
	sides    map[string]int
	ports    map[string]string // tunnel -> forwarded port
	busy     int               // creates, imports, probes and removals running now
	speeding string
	maxUp    int
	maxBusy  int
	broken   []string
	speeds   []control.SpeedPayload
	tests    []string // role and payload of each test

	step      time.Duration                                  // how long each operation takes
	speed     func(method string, n int) control.SpeedResult // nth measurement of a method
	measured  map[string]int
	onSpeed   func(method string)
	live      control.SpeedLiveResult
	load      map[string]control.HostLoad // role -> load reported by speed-live
	createErr map[string]error            // method -> refusal
	removeErr map[string]error            // role+method -> refusal
	badPort   string
}

func newWorld() *world {
	return &world{up: map[string]string{}, sides: map[string]int{}, ports: map[string]string{}, measured: map[string]int{},
		load: map[string]control.HostLoad{}, createErr: map[string]error{}, removeErr: map[string]error{}, step: 20 * time.Millisecond}
}

func (w *world) begin(what string) (end func()) {
	w.mu.Lock()
	if w.speeding != "" {
		w.broken = append(w.broken, what+" during the speed test of "+w.speeding)
	}
	w.busy++
	w.maxBusy = max(w.maxBusy, w.busy)
	w.mu.Unlock()
	time.Sleep(w.step)
	return func() { w.mu.Lock(); w.busy--; w.mu.Unlock() }
}

func (w *world) check(t *testing.T) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, b := range w.broken {
		t.Error(b)
	}
	if len(w.up) != 0 {
		t.Errorf("test tunnels left: %v", w.up)
	}
}

// allowDuring accepts what overlapped the one speed test whose hub connection
// or call was cut: its server ends it a moment later. Everything else counts.
func (w *world) allowDuring(method string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.broken = slices.DeleteFunc(w.broken, func(s string) bool {
		return strings.HasSuffix(s, "during the speed test of "+method) || strings.HasSuffix(s, "during that of "+method)
	})
}

func (w *world) count() int { w.mu.Lock(); defer w.mu.Unlock(); return len(w.up) }

// trialExec is a server with trial2, unless old.
type trialExec struct {
	*fakeExec
	w     *world
	cores int

	polls     int              // speed-live requests, guarded by w.mu
	liveFails func(n int) bool // whether the nth one fails

	old      atomic.Bool // answers like a version before trial2
	probeBad atomic.Bool // probes find no peer

	// Guarded by fakeExec.mu.
	local      []control.TunnelStatus // made on this server, unknown to the hub
	statusFail int                    // status requests that fail from now on
	storeBad   bool                   // the server cannot read its tunnels
}

func (e *trialExec) Status(name string) ([]control.TunnelStatus, error) {
	e.fakeExec.mu.Lock()
	if e.statusFail > 0 {
		e.statusFail--
		e.fakeExec.mu.Unlock()
		return nil, errors.New("systemctl timed out")
	}
	local := slices.Clone(e.local)
	e.fakeExec.mu.Unlock()
	out, err := e.fakeExec.Status(name)
	return append(out, local...), err
}

// has reports whether a tunnel is on this server.
func (e *trialExec) has(name string) bool {
	e.fakeExec.mu.Lock()
	defer e.fakeExec.mu.Unlock()
	return e.running[name] || slices.ContainsFunc(e.local, func(t control.TunnelStatus) bool { return t.Name == name })
}

// madeMethods lists the methods created here, in order.
func (e *trialExec) madeMethods() (out []string) {
	e.fakeExec.mu.Lock()
	defer e.fakeExec.mu.Unlock()
	for _, tc := range e.created {
		out = append(out, tc.Method)
	}
	return out
}

func (e *trialExec) UsedSubnets() ([]int, error) { return nil, nil }

func (e *trialExec) Metrics(context.Context, control.MetricsRequest) (control.NodeMetrics, error) {
	host := control.HostMetrics{Cores: e.cores, MemAvailable: 8 << 30, Caps: []string{control.CapTrial2}}
	if e.old.Load() {
		host.Caps = nil
	}
	return control.NodeMetrics{Host: host}, nil
}

func (e *trialExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	defer e.w.begin("create " + tc.Method)()
	w := e.w
	w.mu.Lock()
	err := w.createErr[tc.Method]
	port := strings.Join(tc.Ports, ",")
	if err == nil && port != "" && port == w.badPort {
		err = fmt.Errorf("port %s is already forwarded by tunnel %q", port, "other")
	}
	if err == nil {
		for name, other := range w.up {
			if hub.Conflicts(tc.Method, other) {
				w.broken = append(w.broken, tc.Method+" next to "+other)
			}
			if port != "" && w.ports[name] == port {
				w.broken = append(w.broken, tc.Method+" and "+other+" both forward "+port)
			}
		}
		w.up[tc.Name], w.sides[tc.Name], w.ports[tc.Name] = tc.Method, 1, port
		w.maxUp = max(w.maxUp, len(w.up))
	}
	w.mu.Unlock()
	if err != nil {
		return control.TunnelResult{}, err
	}
	return e.fakeExec.Create(tc)
}

func (e *trialExec) Import(p control.ImportPayload) (control.TunnelResult, error) {
	defer e.w.begin("import")()
	r, err := e.fakeExec.Import(p)
	e.w.mu.Lock()
	e.w.sides[r.Name]++
	e.w.mu.Unlock()
	return r, err
}

func (e *trialExec) Remove(name string) error {
	defer e.w.begin("remove")()
	w := e.w
	w.mu.Lock()
	err := w.removeErr[e.role+w.up[name]]
	w.mu.Unlock()
	if err != nil {
		return err
	}
	e.fakeExec.mu.Lock()
	was := e.running[name]
	e.local = slices.DeleteFunc(e.local, func(t control.TunnelStatus) bool { return t.Name == name })
	e.fakeExec.mu.Unlock()
	if err := e.fakeExec.Remove(name); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if was {
		if w.sides[name]--; w.sides[name] <= 0 {
			delete(w.up, name)
			delete(w.ports, name)
		}
	}
	return nil
}

func (e *trialExec) RemoveTest(p control.RemoveTestPayload) (control.RemoveTestResult, error) {
	if e.old.Load() {
		return control.RemoveTestResult{}, fmt.Errorf("unsupported action %q", control.ActRemoveTest)
	}
	e.fakeExec.mu.Lock()
	local, fail := slices.Clone(e.local), e.storeBad
	e.fakeExec.mu.Unlock()
	if fail {
		return control.RemoveTestResult{}, errors.New("state.json is corrupt")
	}
	return e.removeTest(p, local, e.Remove)
}

func (e *trialExec) TrialTest(_ context.Context, p control.TestPayload) (control.TestResult, error) {
	defer e.w.begin("probe")()
	e.w.mu.Lock()
	e.w.tests = append(e.w.tests, fmt.Sprintf("%s %s %v", e.role, p.Mode, p.TimeoutMS > 0))
	e.w.mu.Unlock()
	if e.probeBad.Load() {
		return control.TestResult{Name: p.Name, Detail: "peer not reachable through the tunnel yet"}, nil
	}
	jitter := 0.5
	return control.TestResult{Name: p.Name, OK: true, RTTms: 10, JitterMs: &jitter, MTU: 1400}, nil
}

func (e *trialExec) Speed(ctx context.Context, p control.SpeedPayload) (control.SpeedResult, error) {
	w := e.w
	w.mu.Lock()
	m := w.up[p.Name]
	if w.speeding != "" {
		w.broken = append(w.broken, "speed test of "+m+" during that of "+w.speeding)
	}
	if w.busy > 0 {
		w.broken = append(w.broken, fmt.Sprintf("speed test of %s while %d operations run", m, w.busy))
	}
	w.speeding = m
	w.speeds = append(w.speeds, p)
	w.measured[m]++
	n, hook, result := w.measured[m], w.onSpeed, w.speed
	w.mu.Unlock()
	time.Sleep(w.step)
	if hook != nil {
		hook(m)
	}
	w.mu.Lock()
	w.speeding = ""
	w.mu.Unlock()
	if result != nil {
		return result(m, n), nil
	}
	return control.SpeedResult{UpMbps: 1500, DownMbps: 1400, UpPeakMbps: 1600, DownPeakMbps: 1500, UpStreams: 8, DownStreams: 8, Complete: true, Measured: true}, nil
}

func (e *trialExec) SpeedLive(context.Context, control.NamePayload) (control.SpeedLiveResult, error) {
	e.w.mu.Lock()
	defer e.w.mu.Unlock()
	e.polls++
	if e.liveFails != nil && e.liveFails(e.polls) {
		return control.SpeedLiveResult{}, errors.New("no answer")
	}
	r := control.SpeedLiveResult{Load: e.w.load[e.role]}
	if e.role == "iran" {
		r = e.w.live
		r.Load = e.w.load[e.role]
	}
	return r, nil
}

func trialRig(t *testing.T, w *world) (*rig, *trialExec, *trialExec) {
	t.Helper()
	r := newRig(t)
	iran := &trialExec{fakeExec: newExec("iran"), w: w, cores: 16}
	kharej := &trialExec{fakeExec: newExec("kharej"), w: w, cores: 16}
	r.join("tehran", "10.0.0.1", iran)
	r.join("frankfurt", "10.0.0.2", kharej)
	return r, iran, kharej
}

func trialReq(methods ...string) hub.TrialRequest {
	return hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: methods, Ports: []string{"40080"}}
}

func (r *rig) trial(req hub.TrialRequest) ([]hub.TrialResult, error) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 60*time.Second)
	defer cancel()
	var got []hub.TrialResult
	err := r.hub.Trial(ctx, req, func(x hub.TrialResult) { got = append(got, x) })
	return got, err
}

func (r *rig) wait(what string, ok func() bool) {
	r.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			r.t.Fatalf("timed out waiting: %s", what)
		}
	}
}

func (r *rig) finished() *hub.TrialView {
	r.t.Helper()
	r.wait("the trial to end", func() bool { v := r.hub.TrialStatus(); return v != nil && !v.Running })
	return r.hub.TrialStatus()
}

// The core promise: up to N methods are up at once, colliding ones never, each
// on its own port, and nothing else happens during a speed test.
func TestTrialSchedule(t *testing.T) {
	methods := []string{"gre", "xgre", "xfrm-ipsec", "vti", "ipip", "gue-ipip", "vxlan", "tcp", "ws", "udp", "icmp", "pingtunnel", "waterwall", "wireguard"}
	for _, c := range []struct{ asked, want int }{{0, 4}, {1, 1}, {2, 2}, {4, 4}} {
		t.Run(fmt.Sprint(c.asked), func(t *testing.T) {
			w := newWorld()
			r, _, _ := trialRig(t, w)
			req := trialReq(methods...)
			req.Concurrency = c.asked
			got, err := r.trial(req)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, x := range got {
				names = append(names, x.Method)
				if !x.OK || x.Speed == nil || x.Speed.UpMbps != 1500 || x.Speed.UpPeakMbps != 1600 || x.JitterMs == nil || x.MTU != 1400 {
					t.Errorf("%+v speed %+v", x, x.Speed)
				}
			}
			slices.Sort(names)
			want := slices.Sorted(slices.Values(methods))
			if !slices.Equal(names, want) {
				t.Errorf("results for %v, want %v", names, want)
			}
			w.check(t)
			if w.maxUp != c.want {
				t.Errorf("%d methods up at once, want %d", w.maxUp, c.want)
			}
			if c.want > 1 && w.maxBusy < 2 {
				t.Error("nothing was set up at the same time")
			}
			if n := len(r.hub.Pairs()); n != 0 {
				t.Errorf("%d pairs left", n)
			}
			for _, p := range w.speeds {
				if p.Plan == nil || p.Plan.LegacyResponder || p.Bytes != 100<<20 || p.Seconds != 25 {
					t.Fatalf("speed payload %+v", p)
				}
			}
			for _, x := range w.tests {
				if !strings.HasSuffix(x, " quick true") {
					t.Fatalf("test payload %q", x)
				}
			}
		})
	}
}

// `test stop` with four tunnels up: no method starts anymore, all four go.
func TestStopTrialWithFourActive(t *testing.T) {
	w := newWorld()
	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	w.onSpeed = func(string) { once.Do(func() { close(reached) }); <-release }
	r, _, _ := trialRig(t, w)
	if err := r.hub.StartTrial(trialReq("gre", "ipip", "tcp", "vxlan", "ws", "udp")); err != nil {
		t.Fatal(err)
	}
	<-reached
	if n := w.count(); n != 4 {
		t.Fatalf("%d tunnels up, want 4", n)
	}
	v := r.hub.TrialStatus()
	if len(v.Active) != 4 || v.Current != v.Active[0].Method || !v.Partial || v.Selection != "custom" || v.Mode != "quick" || v.Concurrency != 4 || v.EstimateSeconds == 0 {
		t.Fatalf("view: %+v", v)
	}
	phases := map[string]int{}
	for _, a := range v.Active {
		phases[a.Phase]++
	}
	if phases["speed"] != 1 || phases["waiting"] != 3 {
		t.Fatalf("phases: %v", phases)
	}
	r.hub.StopTrial()
	close(release)
	v = r.finished()
	if v.Error == "" || len(v.Results) != 4 || len(v.Active) != 0 || v.Current != "" {
		t.Fatalf("after stop: %+v", v)
	}
	w.allowDuring("gre") // the server ends the canceled one when its tunnel is removed
	w.check(t)
	if n := len(r.hub.Pairs()); n != 0 {
		t.Fatalf("%d pairs left", n)
	}
}

// One method that fails changes nothing for the others.
func TestTrialOneFailingMethod(t *testing.T) {
	w := newWorld()
	w.createErr["ipip"] = errors.New("ip tunnel add: operation not supported")
	r, _, _ := trialRig(t, w)
	got, err := r.trial(trialReq("gre", "ipip", "tcp", "vxlan", "ws"))
	if err != nil || len(got) != 5 {
		t.Fatalf("%v: %+v", err, got)
	}
	for _, x := range got {
		if x.OK == (x.Method == "ipip") {
			t.Errorf("%+v", x)
		}
	}
	w.check(t)
}

// One tunnel that cannot be removed: the others that are up are measured and
// removed, no new method starts, and the hub removes the leftover on its own
// as soon as the server lets it.
func TestTrialLeakingMethodDoesNotStopTheOthersCleanup(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, 50*time.Millisecond, 100*time.Millisecond)
	w := newWorld()
	w.removeErr["kharejgre"] = errors.New("tunnel service is still active")
	r, iran, _ := trialRig(t, w)
	got, err := r.trial(trialReq("gre", "ipip", "tcp", "vxlan", "ws", "udp", "geneve", "wss", "tcpmux", "udpmux", "wsmux", "wssmux"))
	if err == nil || !strings.Contains(err.Error(), "gre could not be removed") {
		t.Fatalf("err = %v", err)
	}
	if len(got) < 4 || len(got) == 12 {
		t.Fatalf("%d results", len(got))
	}
	for _, x := range got {
		if x.OK == (x.Method == "gre") || x.Leftover != (x.Method == "gre") {
			t.Errorf("%+v", x)
		}
	}
	ps := r.hub.Pairs()
	if w.count() != 1 || len(ps) != 1 || ps[0].IranTunnel != "" || ps[0].KharejTunnel == "" || !strings.HasPrefix(ps[0].Name, "trial-old") {
		t.Fatalf("left: %v, pairs %+v", w.up, ps)
	}
	iran.mu.Lock()
	if n := len(iran.running); n != 0 {
		t.Errorf("%d tunnels left on iran", n)
	}
	iran.mu.Unlock()
	w.mu.Lock()
	w.removeErr = map[string]error{}
	w.mu.Unlock()
	r.wait("the leftover to be removed", func() bool { return len(r.hub.Pairs()) == 0 })
	w.check(t)
}

// A server that drops off and comes back in the middle of four tunnels: all
// are removed, and the methods not started yet are still tried.
func TestTrialNodeDropsAndReturns(t *testing.T) {
	w := newWorld()
	r, _, _ := trialRig(t, w)
	var iranID string
	for _, n := range r.hub.Nodes() {
		if n.Name == "tehran" {
			iranID = n.ID
		}
	}
	var once sync.Once
	w.onSpeed = func(string) { once.Do(func() { r.hub.DropNodeForTest(iranID) }) }
	got, err := r.trial(trialReq("gre", "ipip", "tcp", "vxlan", "ws", "udp"))
	if err != nil || len(got) != 6 {
		t.Fatalf("%v: %+v", err, got)
	}
	unmeasured := 0
	for _, x := range got {
		if !x.OK {
			t.Errorf("%+v", x)
		} else if !x.Speed.Measured {
			unmeasured++
		}
	}
	if unmeasured != 1 {
		t.Errorf("%d methods lost their speed test, want only the one under way", unmeasured)
	}
	w.check(t)
	if n := len(r.hub.Pairs()); n != 0 {
		t.Fatalf("%d pairs left", n)
	}
}

// The hub dies with several test tunnels up. The restarted hub removes them
// when the servers connect, without a new trial, and leaves other tunnels be.
func TestHubRestartRemovesSeveralLeftovers(t *testing.T) {
	hub.SetTrialTimers(t, time.Second, 50*time.Millisecond, 100*time.Millisecond)
	w := newWorld()
	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	w.onSpeed = func(string) { once.Do(func() { close(reached) }); <-release }
	r, iran, kharej := trialRig(t, w)
	if err := r.hub.StartTrial(trialReq("gre", "ipip", "tcp", "vxlan")); err != nil {
		t.Fatal(err)
	}
	<-reached
	state := filepath.Join(r.hub.Dir(), "hub.json")
	crashed, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	running := func(e *trialExec) map[string]bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		out := map[string]bool{"mine": true}
		for n := range e.running {
			out[n] = true
		}
		return out
	}
	wasIran, wasKharej := running(iran), running(kharej)
	if len(wasIran) != 5 || len(wasKharej) != 5 {
		t.Fatalf("up before the crash: %v, %v", wasIran, wasKharej)
	}
	r.hub.StopTrial()
	close(release)
	r.finished()
	addr, cert := r.srv.Listener.Addr().String(), r.srv.TLS.Certificates[0]
	r.srv.CloseClientConnections()
	r.hub.Close()
	r.srv.Close()
	// As if that hub had been killed: its state and the tunnels are still there.
	if err := os.WriteFile(state, crashed, 0o600); err != nil {
		t.Fatal(err)
	}
	for e, was := range map[*trialExec]map[string]bool{iran: wasIran, kharej: wasKharej} {
		e.mu.Lock()
		e.running = was
		e.mu.Unlock()
	}
	h2, err := hub.New(hub.Options{Dir: r.hub.Dir(), CertSHA256: r.hub.CertSHA256()})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	if ps := h2.Pairs(); len(ps) != 4 {
		t.Fatalf("restarted hub knows %d of 4 test tunnels", len(ps))
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("port reuse unavailable: %v", err)
	}
	srv2 := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h2.Handler()}, TLS: &tls.Config{Certificates: []tls.Certificate{cert}}}
	srv2.StartTLS()
	defer srv2.Close()
	r.wait("the leftovers to be removed", func() bool { return len(h2.Pairs()) == 0 })
	for _, e := range []*trialExec{iran, kharej} {
		if left := running(e); len(left) != 1 {
			t.Errorf("%s still runs %v", e.role, left)
		}
	}
}

// legacyExec is a server from before trial2 that measures a fixed size.
type legacyExec struct {
	*fakeExec
	mu     sync.Mutex
	speeds []control.SpeedPayload
	tests  int
}

func (e *legacyExec) Test(ctx context.Context, name string) (control.TestResult, error) {
	e.mu.Lock()
	e.tests++
	e.mu.Unlock()
	return e.fakeExec.Test(ctx, name)
}

func (e *legacyExec) Speed(_ context.Context, p control.SpeedPayload) (control.SpeedResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.speeds = append(e.speeds, p)
	return control.SpeedResult{UpMbps: 900, DownMbps: 800, Complete: true, Measured: true}, nil
}

func TestTrialCompatibility(t *testing.T) {
	t.Run("old Iran", func(t *testing.T) {
		w := newWorld()
		r := newRig(t)
		iran := &legacyExec{fakeExec: newExec("iran")}
		r.join("tehran", "10.0.0.1", iran)
		r.join("frankfurt", "10.0.0.2", &trialExec{fakeExec: newExec("kharej"), w: w, cores: 16})
		req := trialReq("gre", "ipip", "tcp")
		req.Concurrency = 4
		if err := r.hub.StartTrial(req); err != nil {
			t.Fatal(err)
		}
		v := r.finished()
		if v.Concurrency != 1 || len(v.Notes) != 1 || !strings.HasPrefix(v.Notes[0], "Iran lacks trial2") || len(v.Results) != 3 || v.Error != "" {
			t.Fatalf("%+v", v)
		}
		for _, p := range iran.speeds {
			if p.Plan != nil {
				t.Fatalf("an older server was sent a plan: %+v", p)
			}
		}
		if s := v.Results[0].Speed; s.UpMbps != 900 || s.UpStreams != 0 || s.UpPeakMbps != 0 {
			t.Fatalf("speed: %+v", s)
		}
	})
	t.Run("old Kharej", func(t *testing.T) {
		w := newWorld()
		r := newRig(t)
		kharej := &legacyExec{fakeExec: newExec("kharej")}
		r.join("tehran", "10.0.0.1", &trialExec{fakeExec: newExec("iran"), w: w, cores: 16})
		r.join("frankfurt", "10.0.0.2", kharej)
		if err := r.hub.StartTrial(trialReq("gre", "frp")); err != nil {
			t.Fatal(err)
		}
		v := r.finished()
		if v.Concurrency != 1 || len(v.Notes) != 2 || !strings.HasPrefix(v.Notes[0], "Kharej lacks trial2") || len(v.Results) != 2 || !v.Results[0].OK || !v.Results[1].OK {
			t.Fatalf("%+v", v)
		}
		if len(w.speeds) != 2 || w.speeds[0].Plan == nil || !w.speeds[0].Plan.LegacyResponder || kharej.tests == 0 {
			t.Fatalf("speeds %+v, kharej tests %d", w.speeds, kharej.tests)
		}
	})
}

// Deep measures the three best again and reports the mean of both.
func TestDeepConfirm(t *testing.T) {
	w := newWorld()
	base := map[string]float64{"gre": 1000, "ipip": 2000, "tcp": 3000, "vxlan": 4000, "ws": 500}
	w.speed = func(m string, n int) control.SpeedResult {
		up := base[m]
		if n == 2 && m == "ipip" {
			return control.SpeedResult{Detail: "speed test responder not reachable"}
		}
		if n == 2 && m == "tcp" {
			up *= 1.2 // exactly 20% is still stable
		}
		if n == 2 && m == "vxlan" {
			up *= 0.7
		}
		return control.SpeedResult{UpMbps: up, DownMbps: base[m], UpPeakMbps: up + 100, DownPeakMbps: base[m], UpStreams: 8 * n, DownStreams: 4, Complete: true, Measured: true}
	}
	r, _, _ := trialRig(t, w)
	req := trialReq("gre", "ipip", "tcp", "vxlan", "ws")
	req.Mode = "deep"
	got, err := r.trial(req)
	if err != nil {
		t.Fatal(err)
	}
	w.check(t)
	by := map[string]hub.TrialResult{}
	for _, x := range got {
		by[x.Method] = x
	}
	if len(got) != 5 || len(by) != 5 {
		t.Fatalf("each method is reported once, at the end: %+v", got)
	}
	want := map[string]int{"gre": 1, "ws": 1, "ipip": 2, "tcp": 2, "vxlan": 2}
	for m, n := range want {
		if w.measured[m] != n {
			t.Errorf("%s measured %d times, want %d", m, w.measured[m], n)
		}
	}
	if x := by["tcp"]; !x.Confirmed || x.Unstable || x.Speed.UpMbps != 3300 || x.Speed.UpPeakMbps != 3700 || x.Speed.UpStreams != 16 {
		t.Errorf("tcp: %+v %+v", x, x.Speed)
	}
	if x := by["vxlan"]; !x.Confirmed || !x.Unstable || x.Speed.UpMbps != 3400 || x.Speed.DownMbps != 4000 {
		t.Errorf("vxlan: %+v %+v", x, x.Speed)
	}
	if x := by["ipip"]; x.Confirmed || !x.OK || x.Speed.UpMbps != 2000 {
		t.Errorf("ipip: %+v %+v", x, x.Speed)
	}
	if p := w.speeds[0].Plan; p.WindowMS < 15000 || len(p.Streams) != 4 {
		t.Errorf("deep plan: %+v", p)
	}
}

// The view shows the current rates while a speed test runs, and the final
// verdict counts Kharej's load as well.
func TestLiveRatesAndHostLimit(t *testing.T) {
	hub.SetTrialTimers(t, 20*time.Millisecond, time.Second, time.Second)
	w := newWorld()
	release := make(chan struct{})
	w.onSpeed = func(string) { <-release }
	w.live = control.SpeedLiveResult{Running: true, UpMbps: 1234, DownMbps: 56}
	w.load["kharej"] = control.HostLoad{CPUPct: 97}
	r, _, _ := trialRig(t, w)
	if err := r.hub.StartTrial(trialReq("gre")); err != nil {
		t.Fatal(err)
	}
	r.wait("live rates", func() bool {
		v := r.hub.TrialStatus()
		return len(v.Active) == 1 && v.Active[0] == hub.TrialActive{Method: "gre", Phase: "speed", UpMbps: 1234, DownMbps: 56}
	})
	time.Sleep(100 * time.Millisecond) // two load samples of Kharej
	close(release)
	v := r.finished()
	s := v.Results[0].Speed
	if !s.HostLimited || s.HostLimitReason != "Kharej: CPU saturated" {
		t.Fatalf("speed: %+v", s)
	}
	why := strings.Join(v.Recommend.Why, "\n")
	for _, part := range []string{"limited by test host: Kharej: CPU saturated", "partial test: only selected methods were compared", "1.50 Gbps"} {
		if !strings.Contains(why, part) {
			t.Errorf("recommendation lacks %q:\n%s", part, why)
		}
	}
}

// Busy, no answer, busy again: those are not two busy seconds in a row.
func TestHostLimitNeedsConsecutiveAnswers(t *testing.T) {
	hub.SetTrialTimers(t, 10*time.Millisecond, time.Second, time.Second)
	w := newWorld()
	w.load["kharej"] = control.HostLoad{CPUPct: 97}
	r, _, kharej := trialRig(t, w)
	kharej.liveFails = func(n int) bool { return n%2 == 0 }
	enough := func() bool { w.mu.Lock(); defer w.mu.Unlock(); return kharej.polls >= 7 }
	w.onSpeed = func(string) { r.wait("polls", enough) }
	got, err := r.trial(trialReq("gre"))
	if err != nil || len(got) != 1 || got[0].Speed == nil {
		t.Fatalf("%v %+v", err, got)
	}
	if got[0].Speed.HostLimited {
		t.Fatalf("host limit without two consecutive busy answers: %+v", got[0].Speed)
	}
}

// A port that a tunnel of the hub forwards is skipped; one that only the
// server knows about costs a second attempt, not the method.
func TestTrialPorts(t *testing.T) {
	w := newWorld()
	w.badPort = "40082"
	r, iran, _ := trialRig(t, w)
	var ids [2]string
	for _, n := range r.hub.Nodes() {
		ids[map[string]int{"tehran": 0, "frankfurt": 1}[n.Name]] = n.ID
	}
	if _, err := r.hub.PutPair(hub.PairSpec{Name: "mine", Iran: ids[0], Kharej: ids[1], Method: "tcp", Ports: []string{"40080", "443=40081"}}); err != nil {
		t.Fatal(err)
	}
	got, err := r.trial(trialReq("gre"))
	if err != nil || len(got) != 1 || !got[0].OK {
		t.Fatalf("%v %+v", err, got)
	}
	if n := len(iran.created); n != 1 || iran.created[0].Ports[0] != "40083" {
		t.Fatalf("created %+v", iran.created)
	}
	// Mappings and "no port" are the owner's business: sent as they are.
	for _, ports := range [][]string{{"9000=9001"}, {"9000", "9001"}, nil} {
		req := trialReq("gre")
		req.Ports = ports
		if got, err := r.trial(req); err != nil || !got[0].OK {
			t.Fatalf("%v %+v", err, got)
		}
		if last := iran.created[len(iran.created)-1].Ports; !slices.Equal(last, ports) {
			t.Fatalf("ports %v, want %v", last, ports)
		}
	}
}

// Trying xfrm-ipsec would capture the owner's GRE tunnel, so it is not tried.
func TestTrialDoesNotTouchTheOwnersGRE(t *testing.T) {
	w := newWorld()
	r, iran, _ := trialRig(t, w)
	var ids [2]string
	for _, n := range r.hub.Nodes() {
		ids[map[string]int{"tehran": 0, "frankfurt": 1}[n.Name]] = n.ID
	}
	p, err := r.hub.PutPair(hub.PairSpec{Name: "mine", Iran: ids[0], Kharej: ids[1], Method: "gretap"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	got, err := r.trial(trialReq("xfrm-ipsec", "ipip"))
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %+v", err, got)
	}
	for _, x := range got {
		if x.OK == (x.Method == "xfrm-ipsec") {
			t.Errorf("%+v", x)
		}
		if x.Method == "xfrm-ipsec" && !strings.Contains(x.Error, `"mine"`) {
			t.Errorf("error does not name the tunnel: %q", x.Error)
		}
	}
	for _, tc := range iran.created {
		if tc.Method == "xfrm-ipsec" {
			t.Error("xfrm-ipsec was created")
		}
	}
}

// While Kharej imports one test tunnel, Iran already creates the next: setting
// up four takes about five steps, not eight. Subnets stay distinct although no
// deploy waits for the one before it to finish.
func TestTrialSetupsOverlapAcrossServers(t *testing.T) {
	w := newWorld()
	w.step = 0
	r := newRig(t)
	const step = 300 * time.Millisecond
	iran := &pacedExec{trialExec: &trialExec{fakeExec: newExec("iran"), w: w, cores: 16}, step: step, used: map[string]int{}}
	kharej := &pacedExec{trialExec: &trialExec{fakeExec: newExec("kharej"), w: w, cores: 16}, step: step, used: map[string]int{}}
	r.join("tehran", "10.0.0.1", iran)
	r.join("frankfurt", "10.0.0.2", kharej)
	var once sync.Once
	var ready time.Duration
	start := time.Now()
	w.onSpeed = func(string) { once.Do(func() { ready = time.Since(start) }) }
	got, err := r.trial(trialReq("gre", "ipip", "vxlan", "tcp"))
	if err != nil || len(got) != 4 {
		t.Fatalf("%v %+v", err, got)
	}
	for _, x := range got {
		if !x.OK {
			t.Errorf("%+v", x)
		}
	}
	w.check(t)
	if ready > 7*step {
		t.Errorf("four setups took %v, want about %v", ready, 5*step)
	}
	seen := map[int]bool{}
	for _, tc := range iran.created {
		if tc.Index == 0 || seen[tc.Index] {
			t.Errorf("subnet %d used twice or not chosen by the hub", tc.Index)
		}
		seen[tc.Index] = true
	}
}

// pacedExec changes one thing at a time and reports subnets only once a
// change is complete, like a real server.
type pacedExec struct {
	*trialExec
	step time.Duration
	used map[string]int
}

func (e *pacedExec) UsedSubnets() ([]int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Collect(maps.Values(e.used)), nil
}

func (e *pacedExec) take(name string, index int) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	for other, n := range e.used {
		if n == index {
			return fmt.Errorf("subnet index %d is already used by tunnel %q", index, other)
		}
	}
	e.used[name] = index
	return nil
}

func (e *pacedExec) Remove(name string) error {
	e.mu.Lock()
	delete(e.used, name)
	e.mu.Unlock()
	return e.trialExec.Remove(name)
}

func (e *pacedExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	time.Sleep(e.step)
	if err := e.take(tc.Name, tc.Index); err != nil {
		return control.TunnelResult{}, err
	}
	return e.trialExec.Create(tc)
}

func (e *pacedExec) Import(p control.ImportPayload) (control.TunnelResult, error) {
	time.Sleep(e.step)
	tc, err := catalog.DecodeSetupLink(p.Link)
	if err == nil {
		err = e.take(tc.Name, tc.Index)
	}
	if err != nil {
		return control.TunnelResult{}, err
	}
	return e.trialExec.Import(p)
}

// A first-time download may take longer than an ordinary operation.
func TestTrialCreateMayUseTheInstallBudget(t *testing.T) {
	r := rigWith(t, hub.Options{OpTimeout: 500 * time.Millisecond})
	r.join("tehran", "10.0.0.1", &delayExec{fakeExec: newExec("iran"), create: 1200 * time.Millisecond})
	r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	got, err := r.trial(trialReq("gre"))
	if err != nil || len(got) != 1 || !got[0].OK {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestTrialHTTP(t *testing.T) {
	w := newWorld()
	r, _, _ := trialRig(t, w)
	call := func(method, path string, body any) (int, string) {
		b, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		r.hub.AdminHandler().ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewReader(b)))
		return rec.Code, rec.Body.String()
	}
	req := trialReq("gre", "ipip", "tcp")
	req.Concurrency = 3
	if code, body := call("POST", "/api/trial/estimate", req); code != 200 || strings.TrimSpace(body) != `{"count":3,"concurrency":3,"seconds":16,"notes":[]}` {
		t.Fatalf("estimate: %d %s", code, body)
	}
	bad := trialReq("gre", "nope")
	for _, path := range []string{"/api/trial/estimate", "/api/trial", "/trial"} {
		if code, body := call("POST", path, bad); code != 400 || !strings.Contains(body, `unknown method \"nope\"; valid methods: 6to4, `) {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	if len(w.speeds) != 0 || r.hub.TrialStatus() != nil {
		t.Fatal("an estimate or a bad request started a trial")
	}
	// The dashboard's session rules apply to the estimate as to the start.
	rec := httptest.NewRecorder()
	r.hub.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/api/trial/estimate", strings.NewReader("{}")))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("estimate without a session: %d", rec.Code)
	}
	code, body := call("GET", "/api/state", nil)
	var st struct {
		Shortlist []string            `json:"trial_shortlist"`
		Presets   map[string][]string `json:"trial_presets"`
		Methods   []string            `json:"trial_methods"`
	}
	if err := json.Unmarshal([]byte(body), &st); code != 200 || err != nil {
		t.Fatalf("state: %d %v", code, err)
	}
	if len(st.Shortlist) != 36 || len(st.Presets) != 7 || len(st.Methods) != 79 {
		t.Fatalf("state: %d in the shortlist, %d presets, %d methods", len(st.Shortlist), len(st.Presets), len(st.Methods))
	}
	// The admin socket streams one line per method and saves the result.
	code, body = call("POST", "/trial", trialReq("gre", "ipip"))
	if lines := strings.Split(strings.TrimSpace(body), "\n"); code != 200 || len(lines) != 2 || !strings.Contains(body, `"up_streams":8`) {
		t.Fatalf("admin trial: %d %s", code, body)
	}
	for _, v := range r.hub.LastTrials() {
		if !v.Partial || v.Selection != "custom" || len(v.Results) != 2 || v.Running {
			t.Errorf("saved: %+v", v)
		}
	}
}

// Results saved before this version still load, and nothing is made up for
// what they lack.
func TestOldLastTrialsStillLoad(t *testing.T) {
	r := newRig(t)
	dir := t.TempDir()
	old := `{"nodes":{},"joins":{},"pairs":{"p1":{"name":"tr-1234a","iran":"a","kharej":"b","method":"gre","id":"p1","revision":2,"state":"healthy","iran_tunnel":"tr-1234a","updated":"2026-01-02T03:04:05Z"}},
	"last_trials":{"a|b":{"running":false,"iran":"a","kharej":"b","total":2,"results":[
	{"method":"gre","ok":true,"rtt_ms":70,"loss_pct":0,"seconds":6.5,"family":"L3-Direct","advice":{"pros":[],"cons":[],"encrypted":false},
	"speed":{"up_mbps":420,"down_mbps":380,"complete":true,"measured":true,"slow":false,"at":"2026-01-02T03:04:05Z"}}],
	"best":"gre","started":"2026-01-02T03:04:05Z","finished":"2026-01-02T03:05:05Z"}}}`
	if err := os.WriteFile(filepath.Join(dir, "hub.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := hub.New(hub.Options{Dir: dir, CertSHA256: r.hub.CertSHA256()})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	v := h.LastTrials()["a|b"]
	if v == nil || v.Best != "gre" || v.Partial || v.Mode != "" || len(v.Results) != 1 || v.Results[0].Speed.UpMbps != 420 || v.Results[0].Speed.UpStreams != 0 {
		t.Fatalf("%+v", v)
	}
	// An older version's test tunnel keeps the names to remove it by. Without
	// the mark of this version it waits for the next trial or the owner.
	p := h.Pairs()[0]
	if p.Name != "trial-old" || p.IranTunnel != "tr-1234a" || p.KharejTunnel != "tr-1234a" || p.Trial {
		t.Fatalf("%+v", p)
	}
}
