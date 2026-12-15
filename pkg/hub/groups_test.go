package hub_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/hub"
)

// groupExec is a fake Iran node that also runs groups.
type groupExec struct {
	*fakeExec
	gmu     sync.Mutex
	puts    []catalog.Group
	removed []string
}

func (g *groupExec) PutGroup(cg catalog.Group) (catalog.Group, error) {
	g.gmu.Lock()
	defer g.gmu.Unlock()
	for i := range cg.Members {
		cg.Members[i].Local = 30000 + i
	}
	g.puts = append(g.puts, cg)
	return cg, nil
}

func (g *groupExec) RemoveGroup(name string) error {
	g.gmu.Lock()
	defer g.gmu.Unlock()
	g.removed = append(g.removed, name)
	return nil
}

func (g *groupExec) GroupStatus(name string) (json.RawMessage, error) {
	return json.RawMessage(`{"name":"` + name + `","healthy":2}`), nil
}

func (g *groupExec) putCount() int { g.gmu.Lock(); defer g.gmu.Unlock(); return len(g.puts) }

type groupRig struct {
	*rig
	iranEx       *groupExec
	iran, k1, k2 string
}

func newGroupRig(t *testing.T) *groupRig {
	r := newRig(t)
	gr := &groupRig{rig: r, iranEx: &groupExec{fakeExec: newExec("iran")}}
	gr.iran = r.join("tehran", "10.0.0.1", gr.iranEx)
	gr.k1 = r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	gr.k2 = r.join("helsinki", "10.0.0.3", newExec("kharej"))
	return gr
}

func (gr *groupRig) deployedPair(t *testing.T, name, kharej, method string) hub.Pair {
	t.Helper()
	p, err := gr.hub.PutPair(hub.PairSpec{Name: name, Iran: gr.iran, Kharej: kharej, Method: method, Ports: []string{"443"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(gr.ctx, 20*time.Second)
	defer cancel()
	if p, err = gr.hub.Deploy(ctx, p.ID); err != nil || p.IranTunnel == "" {
		t.Fatalf("deploy %s: %v %+v", name, err, p)
	}
	return p
}

func TestGroupIsDeployedOnTheIranServerAndFollowsMemberRedeploys(t *testing.T) {
	gr := newGroupRig(t)
	a := gr.deployedPair(t, "de", gr.k1, "tcp")
	b := gr.deployedPair(t, "fi", gr.k2, "wss")
	g, err := gr.hub.PutGroup("", hub.GroupSpec{Name: "web", Iran: gr.iran, Port: 8443, Policy: "failover",
		Members: []hub.GroupMemberSpec{{Pair: a.ID, Target: 443}, {Pair: b.ID, Target: 443, Weight: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(gr.ctx, 20*time.Second)
	defer cancel()
	if g, err = gr.hub.DeployGroup(ctx, g.ID); err != nil || g.State != hub.StateHealthy {
		t.Fatalf("deploy group: %v %+v", err, g)
	}
	put := gr.iranEx.puts[0]
	if put.Name != "web" || put.Port != 8443 || len(put.Members) != 2 || put.Members[0].Tunnel != a.IranTunnel || put.Members[1].Weight != 2 {
		t.Fatalf("node got %+v", put)
	}
	if g.Local[a.ID] != 30000 || g.Local[b.ID] != 30001 {
		t.Fatalf("loopback ports not recorded: %+v", g.Local)
	}

	// Redeploying a member recreates its Iran tunnel (own ports again): the
	// hub must put the group back.
	if _, err := gr.hub.Deploy(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if n := gr.iranEx.putCount(); n != 2 {
		t.Fatalf("group re-applied %d times after a member redeploy, want 2 puts total", n)
	}

	// A member cannot be removed while in the group.
	if err := gr.hub.RemovePair(ctx, a.ID); err == nil || !strings.Contains(err.Error(), "member of group") {
		t.Fatalf("removing a member: %v", err)
	}
	st, err := gr.hub.GroupStatus(ctx, g.ID)
	if err != nil || !strings.Contains(string(st), `"healthy":2`) {
		t.Fatalf("status: %s %v", st, err)
	}
	if err := gr.hub.RemoveGroup(ctx, g.ID, false); err != nil {
		t.Fatal(err)
	}
	if len(gr.iranEx.removed) != 1 || gr.iranEx.removed[0] != "web" {
		t.Fatalf("node removals: %v", gr.iranEx.removed)
	}
	if err := gr.hub.RemovePair(ctx, a.ID); err != nil {
		t.Fatalf("pair removal after the group is gone: %v", err)
	}
}

func TestGroupValidation(t *testing.T) {
	gr := newGroupRig(t)
	a := gr.deployedPair(t, "de", gr.k1, "tcp")
	addon := gr.deployedPair(t, "rh", gr.k2, "rathole")
	kernel := gr.deployedPair(t, "gr", gr.k2, "gretap")
	other, err := gr.hub.PutPair(hub.PairSpec{Name: "rev", Iran: gr.k1, Kharej: gr.k2, Method: "tcp"})
	if err != nil {
		t.Fatal(err)
	}
	spec := func(ms ...hub.GroupMemberSpec) hub.GroupSpec {
		return hub.GroupSpec{Name: "web", Iran: gr.iran, Port: 8443, Members: ms}
	}
	for _, c := range []struct {
		s    hub.GroupSpec
		want string
	}{
		{spec(hub.GroupMemberSpec{Pair: addon.ID, Target: 443}), "built-in port-forward"},
		{spec(hub.GroupMemberSpec{Pair: kernel.ID, Target: 443}), "built-in port-forward"},
		{spec(hub.GroupMemberSpec{Pair: other.ID, Target: 443}), "another Iran server"},
		{spec(hub.GroupMemberSpec{Pair: a.ID}), "service port"},
		{spec(hub.GroupMemberSpec{Pair: a.ID, Target: 443}, hub.GroupMemberSpec{Pair: a.ID, Target: 443}), "listed twice"},
		{spec(), "at least one member"},
		{hub.GroupSpec{Name: "Bad Name!", Iran: gr.iran, Port: 1, Members: []hub.GroupMemberSpec{{Pair: a.ID, Target: 1}}}, "group name"},
	} {
		if _, err := gr.hub.PutGroup("", c.s); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("spec %+v: err=%v, want %q", c.s, err, c.want)
		}
	}
	g, err := gr.hub.PutGroup("", spec(hub.GroupMemberSpec{Pair: a.ID, Target: 443}))
	if err != nil {
		t.Fatal(err)
	}
	// One pair in one group only; one group per port per server.
	if _, err := gr.hub.PutGroup("", hub.GroupSpec{Name: "api", Iran: gr.iran, Port: 9000, Members: []hub.GroupMemberSpec{{Pair: a.ID, Target: 80}}}); err == nil || !strings.Contains(err.Error(), "already in group") {
		t.Fatalf("pair in two groups: %v", err)
	}
	// Name and server are fixed after creation.
	if _, err := gr.hub.PutGroup(g.ID, hub.GroupSpec{Name: "web2", Iran: gr.iran, Port: 8443, Members: []hub.GroupMemberSpec{{Pair: a.ID, Target: 443}}}); err == nil || !strings.Contains(err.Error(), "cannot change") {
		t.Fatalf("rename: %v", err)
	}
	// Editing the member list of the same group is allowed.
	if _, err := gr.hub.PutGroup(g.ID, hub.GroupSpec{Name: "web", Iran: gr.iran, Port: 8443, Policy: "balance", Members: []hub.GroupMemberSpec{{Pair: a.ID, Target: 8443}}}); err != nil {
		t.Fatalf("edit: %v", err)
	}
}

// A node without group support answers with a clear error, and the hub
// records it on the group.
func TestGroupOnANodeWithoutGroupSupport(t *testing.T) {
	r := newRig(t)
	iran := r.join("tehran", "10.0.0.1", newExec("iran"))
	k := r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "de", Iran: iran, Kharej: k, Method: "tcp", Ports: []string{"443"}})
	ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	defer cancel()
	if _, err := r.hub.Deploy(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	g, err := r.hub.PutGroup("", hub.GroupSpec{Name: "web", Iran: iran, Port: 8443, Members: []hub.GroupMemberSpec{{Pair: p.ID, Target: 443}}})
	if err != nil {
		t.Fatal(err)
	}
	if g, err = r.hub.DeployGroup(ctx, g.ID); err == nil || g.State != hub.StateFailed || !strings.Contains(g.LastError, "does not support groups") {
		t.Fatalf("got %v %+v", err, g)
	}
}
