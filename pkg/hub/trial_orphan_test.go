package hub_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// portExec is a node store that, like tunnel validation on a real server,
// refuses a forwarded port another tunnel there already forwards. Status
// lists only tunnels that still exist.
type portExec struct {
	*strictExec
	pmu      sync.Mutex
	ports    map[string][]string // tunnel name -> forwarded ports
	afterNew func(name string)   // runs after a tunnel is saved, before the node answers
}

func newPortExec(role string) *portExec {
	return &portExec{strictExec: newStrict(role), ports: map[string][]string{}}
}

func listenPort(p string) string { return strings.SplitN(p, "=", 2)[0] }

// seed stores a tunnel the hub knows nothing about.
func (p *portExec) seed(name string, ports ...string) {
	p.strictExec.mu.Lock()
	p.exists[name] = true
	p.strictExec.mu.Unlock()
	p.set(name, true)
	p.pmu.Lock()
	p.ports[name] = ports
	p.pmu.Unlock()
}

func (p *portExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	p.pmu.Lock()
	for other, ps := range p.ports {
		for _, a := range ps {
			for _, b := range tc.Ports {
				if listenPort(a) == listenPort(b) {
					p.pmu.Unlock()
					return control.TunnelResult{}, fmt.Errorf("port %s is already forwarded by tunnel %q", listenPort(b), other)
				}
			}
		}
	}
	p.pmu.Unlock()
	r, err := p.strictExec.Create(tc)
	if err != nil {
		return r, err
	}
	p.pmu.Lock()
	p.ports[r.Name] = append([]string(nil), tc.Ports...)
	hook := p.afterNew
	p.afterNew = nil
	p.pmu.Unlock()
	if hook != nil {
		hook(r.Name)
	}
	return r, nil
}

func (p *portExec) Import(ip control.ImportPayload) (control.TunnelResult, error) {
	r, err := p.strictExec.Import(ip)
	if err == nil {
		p.strictExec.mu.Lock()
		p.exists[r.Name] = true
		p.strictExec.mu.Unlock()
	}
	return r, err
}

func (p *portExec) Remove(name string) error {
	if err := p.strictExec.Remove(name); err != nil {
		return err
	}
	p.pmu.Lock()
	delete(p.ports, name)
	p.pmu.Unlock()
	return nil
}

func (p *portExec) RemoveTest(rp control.RemoveTestPayload) (control.RemoveTestResult, error) {
	all, _ := p.Status("")
	all = slices.DeleteFunc(all, func(t control.TunnelStatus) bool { return t.Method != "" }) // the seeded ones
	return p.removeTest(rp, all, p.Remove)
}

func (p *portExec) Status(name string) ([]control.TunnelStatus, error) {
	p.strictExec.mu.Lock()
	defer p.strictExec.mu.Unlock()
	p.fakeExec.mu.Lock()
	defer p.fakeExec.mu.Unlock()
	var out []control.TunnelStatus
	for n := range p.exists {
		if name == "" || n == name {
			out = append(out, control.TunnelStatus{Name: n, Method: p.configLocked(n).Method, Up: true, LinkUp: true, Service: "active"})
		}
	}
	return out, nil
}

func (p *portExec) names() []string {
	p.strictExec.mu.Lock()
	defer p.strictExec.mu.Unlock()
	var out []string
	for n := range p.exists {
		out = append(out, n)
	}
	return out
}

func runTrial(t *testing.T, r *rig, methods ...string) []hub.TrialResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var got []hub.TrialResult
	err := r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: methods, Ports: []string{"40080"}},
		func(x hub.TrialResult) { got = append(got, x) })
	if err != nil {
		t.Fatalf("trial stopped: %v (results %+v)", err, got)
	}
	return got
}

// The user's report: a test tunnel left running on the Iran server without a
// hub record ("tr-0a6f05d", forwarding the test port 40080) made every later
// method fail with "port 40080 is already forwarded by tunnel". The hub cannot
// know whose it is, so it stays, and the methods use other ports.
func TestTrialWorksNextToAnUnknownTunnelHoldingTheTestPort(t *testing.T) {
	r := newRig(t)
	iranEx, kharejEx := newPortExec("iran"), newPortExec("kharej")
	iran := r.join("tehran", "10.0.0.1", iranEx)
	kharej := r.join("frankfurt", "10.0.0.2", kharejEx)

	// The owner's own tunnels: one ordinary, one whose name looks like a test
	// tunnel but belongs to a hub pair (older versions allowed such names).
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	for _, s := range []hub.PairSpec{
		{Name: "nfe", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"6543"}},
		{Name: "tr-1234abc", Iran: iran, Kharej: kharej, Method: "tcp", Ports: []string{"7000"}},
	} {
		p, err := r.hub.PutPairUnchecked(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.hub.Deploy(ctx, p.ID); err != nil {
			t.Fatalf("deploy %s: %v", s.Name, err)
		}
	}
	iranEx.seed("tr-0a6f05d", "40080")
	kharejEx.seed("tr-0a6f05d")

	got := runTrial(t, r, "gre", "gretap", "tcp")
	for _, x := range got {
		if !x.OK {
			t.Fatalf("%s failed: %s", x.Method, x.Error)
		}
	}
	for _, ex := range []*portExec{iranEx, kharejEx} {
		left := strings.Join(ex.names(), ",")
		for _, name := range []string{"tr-0a6f05d", "nfe", "tr-1234abc"} {
			if !strings.Contains(left, name) {
				t.Fatalf("%s: %s was removed: %s", ex.role, name, left)
			}
		}
		if n := len(ex.names()); n != 3 {
			t.Fatalf("%s: test tunnels left: %s", ex.role, left)
		}
	}
}

// How such a leftover appears: the Iran server saves a test tunnel, then its
// hub connection drops before the answer arrives. The hub never learns the
// tunnel exists. The trial must wait for the server to come back, remove the
// tunnel, and still test the remaining methods.
func TestTrialRecoversWhenTheAnswerToACreateIsLost(t *testing.T) {
	defer hub.SetTrialReconnectWait(10 * time.Second)()
	r := newRig(t)
	iranEx, kharejEx := newPortExec("iran"), newPortExec("kharej")
	iran := r.join("tehran", "10.0.0.1", iranEx)
	r.join("frankfurt", "10.0.0.2", kharejEx)
	iranEx.afterNew = func(string) { r.hub.DropNodeForTest(iran) }

	got := runTrial(t, r, "ipip", "gre", "gretap", "tcp")
	if len(got) != 4 {
		t.Fatalf("results = %+v", got)
	}
	if got[0].OK || !strings.Contains(got[0].Error, "connection to node lost") {
		t.Fatalf("ipip: want a lost-connection failure, got %+v", got[0])
	}
	for _, x := range got[1:] {
		if !x.OK {
			t.Fatalf("%s failed after the lost answer: %s", x.Method, x.Error)
		}
	}
	if left := iranEx.names(); len(left) != 0 {
		t.Fatalf("test tunnels left on iran: %v", left)
	}
	if ps := r.hub.Pairs(); len(ps) != 0 {
		t.Fatalf("trial pairs left in hub: %+v", ps)
	}
}

// A server that stays offline stops the trial with one clear error instead
// of failing every remaining method.
func TestTrialStopsWhenAServerStaysOffline(t *testing.T) {
	defer hub.SetTrialReconnectWait(300 * time.Millisecond)()
	r := newRig(t)
	iranEx := newPortExec("iran")
	iran := r.join("tehran", "10.0.0.1", iranEx)
	r.join("frankfurt", "10.0.0.2", newPortExec("kharej"))
	iranEx.afterNew = func(string) { r.hub.DropNodeForTest(iran) }

	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var got []hub.TrialResult
	err := r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"ipip", "gre", "tcp"}, Ports: []string{"40080"}},
		func(x hub.TrialResult) { got = append(got, x) })
	if err == nil || !strings.Contains(err.Error(), "tehran") || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("want a stop naming the offline server, got err=%v results=%+v", err, got)
	}
	if len(got) != 1 {
		t.Fatalf("methods tried while the server was offline: %+v", got)
	}
}

// A lost test tunnel that is provably the hub's but cannot be removed is
// reported, and the next methods use other ports.
func TestTrialReportsALostTestTunnelItCannotRemove(t *testing.T) {
	r := newRig(t)
	iranEx := newPortExec("iran")
	r.join("tehran", "10.0.0.1", iranEx)
	r.join("frankfurt", "10.0.0.2", newPortExec("kharej"))
	runTrial(t, r, "gre")
	lost := iranEx.created[0].Name
	iranEx.seed(lost, "40080") // that create was carried out once more, later
	iranEx.strictExec.mu.Lock()
	iranEx.removeFail = 1
	iranEx.strictExec.mu.Unlock()
	run := func() *hub.TrialView {
		t.Helper()
		if err := r.hub.StartTrial(hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"wireguard", "tcp"}, Ports: []string{"40080"}}); err != nil {
			t.Fatal(err)
		}
		v := r.finished()
		if v.Error != "" || len(v.Results) != 2 || !v.Results[0].OK || !v.Results[1].OK {
			t.Fatalf("%+v", v)
		}
		return v
	}
	if notes := strings.Join(run().Notes, "\n"); !strings.Contains(notes, lost) || !strings.Contains(notes, "tehran") || !strings.Contains(notes, "still active") {
		t.Fatalf("notes: %q", notes)
	}
	run()
	if left := iranEx.names(); len(left) != 0 {
		t.Fatalf("not removed by the next test: %v", left)
	}
}
