package hub_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// samePortExec refuses a port that another running tunnel holds, by the node's rule.
type samePortExec struct{ *ipExec }

func (e *samePortExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	e.mu.Lock()
	last := map[string]catalog.TunnelConfig{}
	for _, o := range e.created {
		last[o.Name] = o
	}
	for n, o := range last {
		if !e.running[n] || n == tc.Name || !tc.SharesForwardAddress(o) {
			continue
		}
		for _, a := range tc.Ports {
			for _, b := range o.Ports {
				if a == b {
					e.mu.Unlock()
					return control.TunnelResult{}, fmt.Errorf("port %s is already forwarded by tunnel %q", a, n)
				}
			}
		}
	}
	e.mu.Unlock()
	return e.ipExec.Create(tc)
}

func TestRedeployAfterMainAddressChangeKeepsTheTunnel(t *testing.T) {
	r := newRig(t)
	ie := &samePortExec{&ipExec{newExec("iran"), []string{"192.0.2.1", "192.0.2.2"}}}
	iran := r.join("teh", "192.0.2.1", ie)
	kharej := r.joinIPs("de", "198.51.100.1", &ipExec{newExec("kharej"), []string{"198.51.100.1", "198.51.100.2"}})
	for len(r.view(iran).IPs) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	mk := func(name, ip, k string) hub.Pair {
		p, err := r.hub.PutPair(hub.PairSpec{Name: name, Iran: iran, Kharej: kharej, Method: "tcp", Ports: []string{"443"}, IranIP: ip, KharejIP: k})
		if err != nil {
			t.Fatal(err)
		}
		if p, err = r.hub.Deploy(r.ctx, p.ID); err != nil {
			t.Fatal(err)
		}
		return p
	}
	half := mk("half", "", "198.51.100.2")
	mk("b", "192.0.2.2", "")
	if err := r.hub.SetNodeAddress(iran, "192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	q, err := r.hub.Deploy(r.ctx, half.ID)
	ie.mu.Lock()
	run := ie.running["half"]
	ie.mu.Unlock()
	t.Logf("redeploy: state=%s iran_tunnel=%q running=%v err=%v", q.State, q.IranTunnel, run, err)
	if !run {
		t.Error("the working tunnel is gone")
	}
}

// lostExec: once armed, the create happens but its answer is late, and removal fails.
type lostExec struct {
	*ipExec
	armed bool
}

func (l *lostExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	res, err := l.ipExec.Create(tc)
	l.mu.Lock()
	armed := l.armed
	if armed {
		l.removeErr = errors.New("busy")
	}
	l.mu.Unlock()
	if armed {
		time.Sleep(1500 * time.Millisecond)
	}
	return res, err
}

func TestLostAnswerDoesNotLeaveTheOldAddress(t *testing.T) {
	r := rigWith(t, hub.Options{OpTimeout: time.Second})
	ie := &lostExec{ipExec: &ipExec{newExec("iran"), []string{"192.0.2.1", "192.0.2.2"}}}
	iran := r.join("teh", "192.0.2.1", ie)
	kharej := r.joinIPs("de", "198.51.100.1", &ipExec{newExec("kharej"), []string{"198.51.100.1"}})
	for len(r.view(iran).IPs) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	p, err := r.hub.PutPair(hub.PairSpec{Name: "x", Iran: iran, Kharej: kharej, Method: "tcp", Ports: []string{"443"}, IranIP: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if p, err = r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	ie.mu.Lock()
	ie.armed = true
	ie.mu.Unlock()
	s := p.PairSpec
	s.IranIP = "" // unpin
	q, err := r.hub.EditPair(r.ctx, p.ID, s)
	ie.mu.Lock()
	on := ie.created[len(ie.created)-1]
	ie.mu.Unlock()
	t.Logf("recorded tunnel=%q bind=%q; on the server it offers ports on %q; err=%v", q.IranTunnel, q.IranBind, on.ForwardBind(), err)
	if q.IranTunnel != "" && q.IranBind != on.ForwardBind() {
		t.Error("stale IranBind")
	}
}

// Unpin, pin again: the record follows.
func TestPortAddressFollowsEdits(t *testing.T) {
	r, _, _, iran, kharej := ipPair(t)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "x", Iran: iran, Kharej: kharej, Method: "tcp", Ports: []string{"443"}, IranIP: "192.0.2.2"})
	if err != nil {
		t.Fatal(err)
	}
	if p, err = r.hub.Deploy(r.ctx, p.ID); err != nil || p.IranBind != "192.0.2.2" {
		t.Fatal(p.IranBind, err)
	}
	for _, c := range [][3]string{{"", "", ""}, {"", "198.51.100.2", "192.0.2.1"}, {"192.0.2.2", "", "192.0.2.2"}, {"", "", ""}} {
		s := p.PairSpec
		s.IranIP, s.KharejIP = c[0], c[1]
		if p, err = r.hub.EditPair(r.ctx, p.ID, s); err != nil || p.IranBind != c[2] {
			t.Errorf("%v: bind %q, %v", c, p.IranBind, err)
		}
	}
}
