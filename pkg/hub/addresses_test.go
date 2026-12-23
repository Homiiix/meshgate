package hub_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
	"meshgate/pkg/node"
)

// ipExec is a server that says which addresses it has.
type ipExec struct {
	*fakeExec
	ips []string
}

func (e *ipExec) Addresses() (control.AddressesResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return control.AddressesResult{Local: slices.Clone(e.ips), PortIP: true}, nil
}

func (e *ipExec) setIPs(ips ...string) { e.mu.Lock(); e.ips = ips; e.mu.Unlock() }

func (r *rig) view(id string) hub.NodeView {
	r.t.Helper()
	for _, n := range r.hub.Nodes() {
		if n.ID == id {
			return n
		}
	}
	r.t.Fatalf("no server %s", id)
	return hub.NodeView{}
}

// joinIPs enrolls a server and waits until the hub knows its addresses.
func (r *rig) joinIPs(name, publicIP string, ex node.Executor) string {
	r.t.Helper()
	id := r.join(name, publicIP, ex)
	for end := time.Now().Add(5 * time.Second); len(r.view(id).IPs) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			r.t.Fatalf("the hub never learned the addresses of %s", name)
		}
	}
	return id
}

func ipPair(t *testing.T) (*rig, *ipExec, *ipExec, string, string) {
	r := newRig(t)
	ie := &ipExec{newExec("iran"), []string{"192.0.2.1", "192.0.2.2", "10.9.0.4"}}
	ke := &ipExec{newExec("kharej"), []string{"198.51.100.1", "198.51.100.2"}}
	return r, ie, ke, r.joinIPs("teh", "192.0.2.1", ie), r.joinIPs("de", "198.51.100.1", ke)
}

func listed(v hub.NodeView) (out []string) {
	for _, ip := range v.IPs {
		out = append(out, ip.IP)
	}
	return out
}

func TestServersReportTheirIPs(t *testing.T) {
	r, _, _, iran, _ := ipPair(t)
	if got := listed(r.view(iran)); !slices.Equal(got, []string{"192.0.2.1", "192.0.2.2"}) {
		t.Errorf("IPs offered: %v; the private one must not be", got)
	}
}

func TestEachTunnelOnItsOwnIPs(t *testing.T) {
	r, ie, ke, iran, kharej := ipPair(t)
	for i, ips := range [][2]string{{"192.0.2.1", "198.51.100.1"}, {"192.0.2.2", "198.51.100.2"}} {
		p, err := r.hub.PutPair(hub.PairSpec{Name: []string{"one", "two"}[i], Iran: iran, Kharej: kharej, Method: "tcp",
			Ports: []string{"443"}, IranIP: ips[0], KharejIP: ips[1]})
		if err != nil {
			t.Fatal(err)
		}
		if p, err = r.hub.Deploy(r.ctx, p.ID); err != nil {
			t.Fatalf("%+v: %v", p, err)
		}
		c, m := ie.created[i], ke.imported[i]
		if !c.PinIPs || c.LocalIP != ips[0] || c.RemoteIP != ips[1] {
			t.Errorf("Iran side: pinned %v, %s -> %s", c.PinIPs, c.LocalIP, c.RemoteIP)
		}
		if !m.PinIPs || m.LocalIP != ips[1] || m.RemoteIP != ips[0] {
			t.Errorf("Kharej side: pinned %v, %s -> %s", m.PinIPs, m.LocalIP, m.RemoteIP)
		}
	}
}

func TestNoChoiceLeavesTunnelsAsTheyWere(t *testing.T) {
	r, ie, _, iran, kharej := ipPair(t)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "auto", Iran: iran, Kharej: kharej, Method: "tcp"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if c := ie.created[0]; c.PinIPs || c.LocalIP != "" || c.RemoteIP != "198.51.100.1" {
		t.Errorf("%+v", c)
	}
}

func TestOneChosenIPUsesTheMainOneOfTheOtherServer(t *testing.T) {
	r, ie, _, iran, kharej := ipPair(t)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "half", Iran: iran, Kharej: kharej, Method: "gre", IranIP: "192.0.2.2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if c := ie.created[0]; !c.PinIPs || c.LocalIP != "192.0.2.2" || c.RemoteIP != "198.51.100.1" {
		t.Errorf("%+v", c)
	}
}

func TestIPBehindNAT(t *testing.T) {
	r := newRig(t)
	ie := &ipExec{newExec("iran"), []string{"10.0.0.5", "10.0.0.6"}}
	ke := &ipExec{newExec("kharej"), []string{"10.1.0.7"}}
	iran, kharej := r.join("teh", "192.0.2.1", ie), r.joinIPs("de", "198.51.100.1", ke)
	if err := r.hub.SetNodeIPs(iran, []hub.NodeIP{{IP: "192.0.2.9", Local: "10.0.0.6", Label: "second"}}); err != nil {
		t.Fatal(err)
	}
	p, err := r.hub.PutPair(hub.PairSpec{Name: "nat", Iran: iran, Kharej: kharej, Method: "tcp", IranIP: "192.0.2.9", KharejIP: "198.51.100.1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if c := ie.created[0]; c.LocalIP != "10.0.0.6" || c.RemoteIP != "198.51.100.1" {
		t.Errorf("Iran side: %s -> %s", c.LocalIP, c.RemoteIP)
	}
	if m := ke.imported[0]; m.LocalIP != "10.1.0.7" || m.RemoteIP != "192.0.2.9" {
		t.Errorf("Kharej side: %s -> %s", m.LocalIP, m.RemoteIP)
	}
	if err := r.hub.SetNodeIPs(iran, nil); err == nil || !strings.Contains(err.Error(), `"nat"`) {
		t.Errorf("an address in use was removed: %v", err)
	}
}

func TestIPChoicesThatCannotWork(t *testing.T) {
	r, _, _, iran, kharej := ipPair(t)
	for want, s := range map[string]hub.PairSpec{
		"has no address 203.0.113.9":     {Method: "tcp", IranIP: "203.0.113.9"},
		"has no address 192.0.2.2":       {Method: "tcp", KharejIP: "192.0.2.2"},
		"wireguard cannot be kept":       {Method: "wireguard", IranIP: "192.0.2.2"},
		"backpack cannot be kept":        {Method: "backpack", KharejIP: "198.51.100.2", Ports: []string{"443"}},
		"is not an IPv4 address":         {Method: "tcp", IranIP: "second"},
		"wireguard cannot be kept to ch": {Method: "gre", BackupMethod: "wireguard", IranIP: "192.0.2.2"},
	} {
		s.Name, s.Iran, s.Kharej = "x", iran, kharej
		if _, err := r.hub.PutPair(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}

func TestOldServerRefusesChosenIPs(t *testing.T) {
	r := newRig(t)
	ie, ke := &ipExec{newExec("iran"), []string{"192.0.2.1", "192.0.2.2"}}, newExec("kharej") // de predates the choice
	iran, kharej := r.joinIPs("teh", "192.0.2.1", ie), r.join("de", "198.51.100.1", ke)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "x", Iran: iran, Kharej: kharej, Method: "gre", IranIP: "192.0.2.2"})
	if err == nil {
		_, err = r.hub.Deploy(r.ctx, p.ID)
	}
	if err == nil || !strings.Contains(err.Error(), "de") || !strings.Contains(err.Error(), "update") {
		t.Errorf("%v", err)
	}
	if len(ie.created) != 0 {
		t.Error("a tunnel was made although one server ignores the choice")
	}
}

func TestLostIPLeavesTheRunningTunnel(t *testing.T) {
	r, ie, _, iran, kharej := ipPair(t)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "x", Iran: iran, Kharej: kharej, Method: "gre", IranIP: "192.0.2.2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	ie.setIPs("192.0.2.1")
	if _, err = r.hub.Deploy(r.ctx, p.ID); err == nil || !strings.Contains(err.Error(), "192.0.2.2") {
		t.Errorf("redeploy: %v", err)
	}
	s := p.PairSpec
	s.Ports = []string{"443"}
	if _, err = r.hub.EditPair(r.ctx, p.ID, s); err == nil || !strings.Contains(err.Error(), "192.0.2.2") {
		t.Errorf("edit: %v", err)
	}
	if len(ie.removed) != 0 {
		t.Errorf("the running tunnel was removed: %v", ie.removed)
	}
}

func TestEditMovesATunnelToAnotherIP(t *testing.T) {
	r, ie, _, iran, kharej := ipPair(t)
	var ids []string
	for i, name := range []string{"one", "two"} {
		p, err := r.hub.PutPair(hub.PairSpec{Name: name, Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"},
			IranIP: []string{"192.0.2.1", "192.0.2.2"}[i]})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = r.hub.Deploy(r.ctx, p.ID); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, p.ID)
	}
	p, _ := r.hub.Pair(ids[1])
	s := p.PairSpec
	s.IranIP = "192.0.2.1"
	if _, err := r.hub.EditPair(r.ctx, p.ID, s); err == nil || !strings.Contains(err.Error(), "already forwarded") {
		t.Errorf("443 twice on one address: %v", err)
	}
	s = p.PairSpec
	s.KharejIP = "198.51.100.2"
	if _, err := r.hub.EditPair(r.ctx, p.ID, s); err != nil {
		t.Fatal(err)
	}
	if c := ie.created[len(ie.created)-1]; c.LocalIP != "192.0.2.2" || c.RemoteIP != "198.51.100.2" {
		t.Errorf("after the edit: %s -> %s", c.LocalIP, c.RemoteIP)
	}
}

// Tests between chosen addresses.

func TestTrialOverChosenIPs(t *testing.T) {
	r, ie, ke, iran, kharej := ipPair(t)
	var got []hub.TrialResult
	err := r.hub.Trial(r.ctx, hub.TrialRequest{Iran: iran, Kharej: kharej, Methods: []string{"gre"}, IranIP: "192.0.2.2", KharejIP: "198.51.100.2"},
		func(tr hub.TrialResult) { got = append(got, tr) })
	if err != nil || len(got) != 1 || !got[0].OK {
		t.Fatalf("%v %+v", err, got)
	}
	if c := ie.created[0]; !c.PinIPs || c.LocalIP != "192.0.2.2" || c.RemoteIP != "198.51.100.2" {
		t.Errorf("Iran side: %+v", c)
	}
	if m := ke.imported[0]; !m.PinIPs || m.LocalIP != "198.51.100.2" || m.RemoteIP != "192.0.2.2" {
		t.Errorf("Kharej side: %+v", m)
	}
}

func TestTrialSkipsMethodsThatCannotKeepToIPs(t *testing.T) {
	r, _, _, iran, kharej := ipPair(t)
	req := hub.TrialRequest{Iran: iran, Kharej: kharej, Preset: "all"}
	all, err := r.hub.EstimateTrial(req)
	if err != nil {
		t.Fatal(err)
	}
	req.IranIP = "192.0.2.2"
	some, err := r.hub.EstimateTrial(req)
	if err != nil {
		t.Fatal(err)
	}
	if some.Count == 0 || some.Count >= all.Count || !strings.Contains(strings.Join(some.Notes, "\n"), "wireguard") {
		t.Errorf("%d of %d methods, notes %q", some.Count, all.Count, some.Notes)
	}
	req.Preset, req.Methods = "", []string{"wireguard"}
	if _, err := r.hub.EstimateTrial(req); err == nil || !strings.Contains(err.Error(), "cannot be kept") {
		t.Errorf("wireguard by name: %v", err)
	}
	req.Methods, req.IranIP = []string{"gre"}, "203.0.113.1"
	if _, err := r.hub.EstimateTrial(req); err == nil || !strings.Contains(err.Error(), "no address 203.0.113.1") {
		t.Errorf("unknown IP: %v", err)
	}
}

// A tunnel with one chosen IP stays on the main address it was set up with,
// also when the owner makes another one the main address.
func TestPortsAreHeldWhereTheTunnelRuns(t *testing.T) {
	r, ie, _, iran, kharej := ipPair(t)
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
	mk("half", "", "198.51.100.2") // on 192.0.2.1
	b := mk("b", "192.0.2.2", "")
	if err := r.hub.SetNodeAddress(iran, "192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	s := b.PairSpec
	s.IranIP = "192.0.2.1"
	if _, err := r.hub.EditPair(r.ctx, b.ID, s); err == nil || !strings.Contains(err.Error(), "already forwarded") {
		t.Errorf("443 twice on 192.0.2.1: %v", err)
	}
	if len(ie.removed) != 0 {
		t.Errorf("removed before the port was checked: %v", ie.removed)
	}
}

// forgetful was replaced by an older version after the hub asked: it makes
// the tunnel but does not know that it has to keep to an IP.
type forgetful struct{ *ipExec }

func (f *forgetful) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	tc.PinIPs = false
	return f.ipExec.Create(tc)
}

func TestTunnelThatIgnoresTheChoiceIsRemoved(t *testing.T) {
	r := newRig(t)
	ie := &forgetful{&ipExec{newExec("iran"), []string{"192.0.2.1", "192.0.2.2"}}}
	ke := &ipExec{newExec("kharej"), []string{"198.51.100.1"}}
	iran, kharej := r.join("teh", "192.0.2.1", ie), r.joinIPs("de", "198.51.100.1", ke)
	for end := time.Now().Add(5 * time.Second); len(r.view(iran).IPs) == 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
	}
	p, err := r.hub.PutPair(hub.PairSpec{Name: "x", Iran: iran, Kharej: kharej, Method: "gre", IranIP: "192.0.2.2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.hub.Deploy(r.ctx, p.ID); err == nil || !strings.Contains(err.Error(), "update") {
		t.Errorf("%v", err)
	}
	if !slices.Contains(ie.removed, "x") || len(ke.imported) != 0 {
		t.Errorf("removed %v, imported %d", ie.removed, len(ke.imported))
	}
}
