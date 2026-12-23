package hub_test

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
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

// silent's tunnel stops passing traffic once it is told to.
type silent struct {
	*ipExec
	now atomic.Bool
}

func (s *silent) Test(ctx context.Context, name string) (control.TestResult, error) {
	if s.now.Load() && name == "half" {
		return control.TestResult{Name: name, Detail: "peer not reachable through the tunnel yet"}, nil
	}
	return s.ipExec.Test(ctx, name)
}

// An edit passes no traffic, and the old settings cannot come back: their port
// is taken on the server's new main address. The useless tunnel must not stay.
func TestUselessTunnelGoesWhenTheOldOneCannotComeBack(t *testing.T) {
	defer hub.SetTestWindow(300 * time.Millisecond)()
	r := newRig(t)
	ie := &silent{ipExec: &ipExec{newExec("iran"), []string{"192.0.2.1", "192.0.2.2"}}}
	ke := &ipExec{newExec("kharej"), []string{"198.51.100.1", "198.51.100.2"}}
	iran, kharej := r.joinIPs("teh", "192.0.2.1", ie), r.joinIPs("de", "198.51.100.1", ke)
	half := r.up(hub.PairSpec{Name: "half", Iran: iran, Kharej: kharej, Method: "tcp", Ports: []string{"443"}, KharejIP: "198.51.100.2"}) // on 192.0.2.1
	r.up(hub.PairSpec{Name: "b", Iran: iran, Kharej: kharej, Method: "tcp", Ports: []string{"443"}, IranIP: "192.0.2.2"})
	if err := r.hub.SetNodeAddress(iran, "192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	ie.now.Store(true)
	s := half.PairSpec
	s.Ports = []string{"8443"}
	q, err := r.hub.EditPair(r.ctx, half.ID, s)
	if err == nil || !strings.Contains(err.Error(), "could not be restored") || !strings.Contains(err.Error(), `"b"`) {
		t.Fatalf("%v", err)
	}
	runs := func(e *ipExec, name string) bool { e.mu.Lock(); defer e.mu.Unlock(); return e.running[name] }
	if q.IranTunnel != "" || q.KharejTunnel != "" || runs(ie.ipExec, "half") || runs(ke, "half") {
		t.Errorf("left behind: %q %q", q.IranTunnel, q.KharejTunnel)
	}
	if !runs(ie.ipExec, "b") {
		t.Error("the other tunnel is gone")
	}
	if strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), "no tunnel is running now") {
		t.Errorf("misleading: %v", err)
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
	r := newRig(t)
	ie := &samePortExec{&ipExec{newExec("iran"), []string{"192.0.2.1", "192.0.2.2"}}}
	iran, kharej := r.joinIPs("teh", "192.0.2.1", ie), r.join("de", "198.51.100.1", newExec("kharej"))
	a := r.up(hub.PairSpec{Name: "a", Iran: iran, Kharej: kharej, Method: "tcp", Ports: []string{"443"}})
	if _, err := r.hub.PutGroup("", hub.GroupSpec{Name: "g", Iran: iran, Port: 9100, Members: []hub.GroupMemberSpec{{Pair: a.ID, Target: 443}}}); err != nil {
		t.Fatal(err)
	}
	ie.mu.Lock() // what the group does to its member on a real server
	member := ie.created[0]
	member.ForwardHost, member.Ports = "127.0.0.1", []string{"30000=443"}
	ie.created = append(ie.created, member)
	ie.mu.Unlock()
	r.up(hub.PairSpec{Name: "c", Iran: iran, Kharej: kharej, Method: "tcp", Ports: []string{"443"}})

	s := a.PairSpec
	s.Profile = "turbo"
	_, redeploy := r.hub.Deploy(r.ctx, a.ID)
	_, edit := r.hub.EditPair(r.ctx, a.ID, s)
	for what, err := range map[string]error{"redeploy": redeploy, "edit": edit} {
		if err == nil || !strings.Contains(err.Error(), `"c"`) {
			t.Errorf("%s: %v", what, err)
		}
	}
	ie.mu.Lock()
	defer ie.mu.Unlock()
	if !ie.running["a"] || len(ie.removed) != 0 {
		t.Errorf("the working member is gone: removed %v", ie.removed)
	}
}
