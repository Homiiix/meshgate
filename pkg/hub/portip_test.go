package hub_test

import (
	"context"
	"encoding/json"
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

func (r *rig) up(s hub.PairSpec) hub.Pair {
	r.t.Helper()
	p, err := r.hub.PutPair(s)
	if err != nil {
		r.t.Fatal(err)
	}
	if p, err = r.hub.Deploy(r.ctx, p.ID); err != nil {
		r.t.Fatalf("%s: %v", s.Name, err)
	}
	return p
}

func TestUsersOnOneIPTunnelOverAnother(t *testing.T) {
	r, ie, ke, iran, kharej := ipPair(t)
	s := hub.PairSpec{Name: "x", Iran: iran, Kharej: kharej, Method: "tcp", Ports: []string{"443"}, IranIP: "192.0.2.1", PortIP: "192.0.2.2"}
	p := r.up(s)
	if c := ie.created[0]; c.LocalIP != "192.0.2.1" || c.PortIP != "192.0.2.2" || !c.PinIPs {
		t.Errorf("Iran side: %+v", c)
	}
	if m := ke.imported[0]; m.RemoteIP != "192.0.2.1" || m.PortIP != "" {
		t.Errorf("Kharej side: %+v", m)
	}
	if p.IranBind != "192.0.2.2" {
		t.Errorf("ports recorded on %q", p.IranBind)
	}
	// 443 is free on the tunnel's IP and taken on the users' IP.
	r.up(hub.PairSpec{Name: "y", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"}, IranIP: "192.0.2.1"})
	z := r.up(hub.PairSpec{Name: "z", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"80"}})
	q := z.PairSpec
	q.Ports, q.PortIP = []string{"443"}, "192.0.2.2"
	if _, err := r.hub.EditPair(r.ctx, z.ID, q); err == nil || !strings.Contains(err.Error(), "already forwarded") {
		t.Errorf("443 twice on 192.0.2.2: %v", err)
	}
}

// Without a chosen tunnel IP the tunnel itself stays as it is, so this also
// works for the methods that cannot be kept to an IP.
func TestPortIPAlone(t *testing.T) {
	r, ie, _, iran, kharej := ipPair(t)
	r.up(hub.PairSpec{Name: "wg", Iran: iran, Kharej: kharej, Method: "wireguard", Ports: []string{"443"}, PortIP: "192.0.2.2"})
	if c := ie.created[0]; c.PinIPs || c.LocalIP != "" || c.PortIP != "192.0.2.2" {
		t.Errorf("%+v", c)
	}
	for want, s := range map[string]hub.PairSpec{
		"add-on":                      {Method: "backpack", Ports: []string{"443"}, PortIP: "192.0.2.2"},
		"has no address 198.51.100.1": {Method: "tcp", Ports: []string{"443"}, PortIP: "198.51.100.1"},
	} {
		s.Name, s.Iran, s.Kharej = "x", iran, kharej
		if _, err := r.hub.PutPair(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	if err := r.hub.SetNodeIPs(iran, []hub.NodeIP{{IP: "192.0.2.2", Local: "10.9.0.4"}}); err == nil || !strings.Contains(err.Error(), `"wg"`) {
		t.Errorf("the ports' IP was changed under a tunnel: %v", err)
	}
}

// v212 knows chosen IPs, but not an own IP for the ports.
type v212 struct{ *ipExec }

func (v *v212) Addresses() (control.AddressesResult, error) {
	res, err := v.ipExec.Addresses()
	res.PortIP = false
	return res, err
}

func TestPortIPNeedsAnIranServerThatKnowsIt(t *testing.T) {
	r := newRig(t)
	ie := &v212{&ipExec{newExec("iran"), []string{"192.0.2.1", "192.0.2.2"}}}
	ke := newExec("kharej") // its version does not matter
	iran, kharej := r.joinIPs("teh", "192.0.2.1", ie), r.join("de", "198.51.100.1", ke)
	s := hub.PairSpec{Name: "x", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"}, PortIP: "192.0.2.2"}
	if _, err := r.hub.PutPair(s); err == nil || !strings.Contains(err.Error(), "teh") || !strings.Contains(err.Error(), "update") {
		t.Errorf("%v", err)
	}
	if len(ie.created) != 0 {
		t.Error("created anyway")
	}
}

// deaf went back to a version that ignores the ports' IP after it was asked.
type deaf struct{ *ipExec }

func (d *deaf) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	res, err := d.ipExec.Create(tc)
	res.PortIP = ""
	return res, err
}

func TestPortsOpenedOnEveryIPAreTakenBack(t *testing.T) {
	r := newRig(t)
	ie := &deaf{&ipExec{newExec("iran"), []string{"192.0.2.1", "192.0.2.2"}}}
	iran, kharej := r.joinIPs("teh", "192.0.2.1", ie), r.join("de", "198.51.100.1", newExec("kharej"))
	p, err := r.hub.PutPair(hub.PairSpec{Name: "x", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"}, PortIP: "192.0.2.2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.hub.Deploy(r.ctx, p.ID); err == nil || !strings.Contains(err.Error(), "update") || !slices.Contains(ie.removed, "x") {
		t.Errorf("%v; removed %v", err, ie.removed)
	}
}

// ironServer refuses taken ports, changes the members of a group and gives them
// back like a real Iran node, and can have a tunnel that passes no traffic.
type ironServer struct {
	*samePortExec
	gmu    sync.Mutex
	groups map[string]catalog.Group
	next   int
	silent string
}

func newIronServer(ips ...string) *ironServer {
	return &ironServer{samePortExec: &samePortExec{&ipExec{newExec("iran"), ips}}, groups: map[string]catalog.Group{}, next: 30000}
}

func (s *ironServer) Test(ctx context.Context, name string) (control.TestResult, error) {
	s.gmu.Lock()
	defer s.gmu.Unlock()
	if name == s.silent {
		return control.TestResult{Name: name, Detail: "peer not reachable through the tunnel yet"}, nil
	}
	return s.samePortExec.Test(ctx, name)
}

func (s *ironServer) mute(name string) { s.gmu.Lock(); s.silent = name; s.gmu.Unlock() }

func (s *ironServer) runs(name string) bool { s.mu.Lock(); defer s.mu.Unlock(); return s.running[name] }

// serve gives a member its loopback port, or leaves it that port on its own.
func (s *ironServer) serve(m catalog.GroupMember, host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range slices.Backward(s.created) {
		if c.Name == m.Tunnel {
			c.ForwardHost, c.Ports = host, []string{fmt.Sprintf("%d=%d", m.Local, m.Target)}
			s.created = append(s.created, c)
			return
		}
	}
}

func (s *ironServer) PutGroup(g catalog.Group) (catalog.Group, error) {
	_ = s.RemoveGroup(g.Name)
	s.gmu.Lock()
	defer s.gmu.Unlock()
	for i := range g.Members {
		g.Members[i].Local = s.next
		s.next++
		s.serve(g.Members[i], "127.0.0.1")
	}
	s.groups[g.Name] = g
	return g, nil
}

func (s *ironServer) RemoveGroup(name string) error {
	s.gmu.Lock()
	defer s.gmu.Unlock()
	for _, m := range s.groups[name].Members {
		s.serve(m, "")
	}
	delete(s.groups, name)
	return nil
}

func (s *ironServer) GroupStatus(string) (json.RawMessage, error) { return json.RawMessage("{}"), nil }

func (r *rig) group(id, iran string, members ...hub.Pair) hub.Group {
	r.t.Helper()
	s := hub.GroupSpec{Name: "g", Iran: iran, Port: 9100}
	for _, p := range members {
		s.Members = append(s.Members, hub.GroupMemberSpec{Pair: p.ID, Target: 443})
	}
	g, err := r.hub.PutGroup(id, s)
	if err == nil {
		g, err = r.hub.DeployGroup(r.ctx, g.ID)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return g
}

// ironRig has servers with two IPs each.
func ironRig(t *testing.T) (r *rig, ie *ironServer, ke *ipExec, spec func(name string, ports ...string) hub.PairSpec) {
	r, ie = newRig(t), newIronServer("192.0.2.1", "192.0.2.2")
	ke = &ipExec{newExec("kharej"), []string{"198.51.100.1", "198.51.100.2"}}
	iran, kharej := r.joinIPs("teh", "192.0.2.1", ie), r.joinIPs("de", "198.51.100.1", ke)
	return r, ie, ke, func(name string, ports ...string) hub.PairSpec {
		return hub.PairSpec{Name: name, Iran: iran, Kharej: kharej, Method: "tcp", Ports: ports}
	}
}

// An edit passes no traffic, and the old settings cannot come back: their port
// is taken on the server's new main address. The useless tunnel must not stay.
func TestUselessTunnelGoesWhenTheOldOneCannotComeBack(t *testing.T) {
	defer hub.SetTestWindow(300 * time.Millisecond)()
	r, ie, ke, spec := ironRig(t)
	s, o := spec("half", "443"), spec("b", "443")
	s.KharejIP, o.IranIP = "198.51.100.2", "192.0.2.2"
	half := r.up(s) // on 192.0.2.1
	r.up(o)
	if err := r.hub.SetNodeAddress(s.Iran, "192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	ie.mute("half")
	s.Ports = []string{"8443"}
	q, err := r.hub.EditPair(r.ctx, half.ID, s)
	if err == nil || !strings.Contains(err.Error(), "could not be restored") || !strings.Contains(err.Error(), `"b"`) || strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("%v", err)
	}
	ke.mu.Lock()
	kharejRuns := ke.running["half"]
	ke.mu.Unlock()
	if q.IranTunnel != "" || q.KharejTunnel != "" || ie.runs("half") || kharejRuns {
		t.Errorf("left behind: %q %q", q.IranTunnel, q.KharejTunnel)
	}
	if !ie.runs("b") {
		t.Error("the other tunnel is gone")
	}
	if q.State != hub.StateFailed || !slices.Equal(q.Ports, []string{"443"}) {
		t.Errorf("%+v", q)
	}
}

// Without ports there is nothing to offer, and the IP is free to change.
func TestPortIPGoesWithTheLastPort(t *testing.T) {
	r, _, _, iran, kharej := ipPair(t)
	p := r.up(hub.PairSpec{Name: "x", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"}, PortIP: "192.0.2.2"})
	s := p.PairSpec
	s.Ports = nil
	p, err := r.hub.EditPair(r.ctx, p.ID, s)
	if err != nil || p.PortIP != "" || p.IranBind != "" {
		t.Errorf("%v %+v", err, p)
	}
	if err := r.hub.SetNodeIPs(iran, []hub.NodeIP{{IP: "192.0.2.2", Local: "10.9.0.4"}}); err != nil {
		t.Error(err)
	}
}

// A group member gave its port up, and another tunnel took it. Setting the
// member up again needs that port for a moment: refuse before it is removed.
func TestRedeployOfAGroupMemberWhosePortIsTaken(t *testing.T) {
	r, ie, _, spec := ironRig(t)
	a := r.up(spec("a", "443"))
	g := r.group("", a.Iran, a)
	r.up(spec("c", "443"))
	refused := func(when string) {
		t.Helper()
		s := a.PairSpec
		s.Profile = "turbo"
		_, redeploy := r.hub.Deploy(r.ctx, a.ID)
		_, edit := r.hub.EditPair(r.ctx, a.ID, s)
		for what, err := range map[string]error{"redeploy": redeploy, "edit": edit} {
			if err == nil || !strings.Contains(err.Error(), `"c"`) {
				t.Errorf("%s %s: %v", what, when, err)
			}
		}
		if !ie.runs("a") {
			t.Fatalf("the working tunnel is gone %s", when)
		}
	}
	refused("in the group")
	if err := r.hub.RemoveGroup(r.ctx, g.ID, false); err != nil {
		t.Fatal(err)
	}
	refused("after the group")
}

// A tunnel that left a group keeps the port it had there. Its old port is free
// for the others: nothing about them may be refused or lost for it.
func TestFormerGroupMemberDoesNotHoldItsOldPort(t *testing.T) {
	defer hub.SetTestWindow(300 * time.Millisecond)()
	r, ie, _, spec := ironRig(t)
	a := r.up(spec("a", "443"))
	g := r.group("", a.Iran, a)
	b := r.up(spec("b", "443"))
	g = r.group(g.ID, a.Iran, a, b)
	g = r.group(g.ID, a.Iran, b) // a left
	if _, err := r.hub.Deploy(r.ctx, b.ID); err != nil {
		t.Errorf("redeploy of a member: %v", err)
	}
	c := r.up(spec("c", "443"))
	if err := r.hub.RemoveGroup(r.ctx, g.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.hub.Deploy(r.ctx, c.ID); err != nil { // also how keys are changed
		t.Errorf("redeploy: %v", err)
	}
	ie.mute("c")
	s := c.PairSpec
	s.Ports = []string{"8443"}
	if q, err := r.hub.EditPair(r.ctx, c.ID, s); err == nil || !strings.Contains(err.Error(), "previous settings") || strings.Contains(err.Error(), "could not be restored") || q.IranTunnel == "" || !ie.runs("c") {
		t.Errorf("restore: %v %+v", err, q)
	}
	ie.mute("")
	// Set up again on a port of its own, a holds that one.
	s = a.PairSpec
	s.Ports = []string{"9443"}
	if _, err := r.hub.EditPair(r.ctx, a.ID, s); err != nil {
		t.Fatal(err)
	}
	s = c.PairSpec
	s.Ports = []string{"9443"}
	if _, err := r.hub.EditPair(r.ctx, c.ID, s); err == nil || !strings.Contains(err.Error(), `"a"`) || !ie.runs("c") {
		t.Errorf("9443 twice: %v", err)
	}
}

// An IP that was away for a moment: the hub asks before it judges the ports.
func TestRedeployJudgesPortsWithFreshIPs(t *testing.T) {
	r, ie, _, spec := ironRig(t)
	s := spec("x", "443")
	s.IranIP = "192.0.2.2"
	x := r.up(s)
	s = spec("b", "443")
	s.IranIP = "192.0.2.1"
	b := r.up(s)
	ie.setIPs("192.0.2.1")
	if _, err := r.hub.Deploy(r.ctx, x.ID); err == nil || !strings.Contains(err.Error(), "no address 192.0.2.2") {
		t.Errorf("the IP is gone: %v", err)
	}
	if _, err := r.hub.Deploy(r.ctx, b.ID); err != nil { // the hub's list lacks it now
		t.Error(err)
	}
	ie.setIPs("192.0.2.1", "192.0.2.2")
	if _, err := r.hub.Deploy(r.ctx, x.ID); err != nil {
		t.Errorf("the IP is back: %v", err)
	}
	if !ie.runs("x") || !ie.runs("b") {
		t.Error("a tunnel is gone")
	}
}
