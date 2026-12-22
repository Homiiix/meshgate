package hub_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/hub"
)

// Editing a pair moves it: the old tunnels are removed from the servers they
// ran on, and the new ones are built with the new settings.
func TestEditMovesAPairToAnotherKharejServerAndMethod(t *testing.T) {
	r := newRig(t)
	iranEx, k1Ex, k2Ex := newExec("iran"), newExec("kharej"), newExec("kharej")
	iran := r.join("tehran", "10.0.0.1", iranEx)
	k1 := r.join("frankfurt", "10.0.0.2", k1Ex)
	k2 := r.join("helsinki", "10.0.0.3", k2Ex)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: k1, Method: "tcp", Ports: []string{"443"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	if p, err = r.hub.Deploy(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	oldIran, oldKh := p.IranTunnel, p.KharejTunnel

	q, err := r.hub.EditPair(ctx, p.ID, hub.PairSpec{Name: "web2", Iran: iran, Kharej: k2, Method: "wss", Ports: []string{"443", "8443=80"}, Profile: "turbo"})
	if err != nil {
		t.Fatalf("edit: %v", err)
	}
	if q.State != hub.StateHealthy || q.Kharej != k2 || q.Method != "wss" || q.Name != "web2" || len(q.Ports) != 2 || q.Profile != "turbo" {
		t.Fatalf("edited pair: %+v", q)
	}
	if !contains(iranEx.removed, oldIran) || !contains(k1Ex.removed, oldKh) {
		t.Fatalf("old tunnels not removed where they ran: iran %v, frankfurt %v", iranEx.removed, k1Ex.removed)
	}
	if len(k2Ex.imported) != 1 || len(k2Ex.removed) != 0 {
		t.Fatalf("new tunnel must be built on helsinki: imported %d removed %v", len(k2Ex.imported), k2Ex.removed)
	}
	last := iranEx.created[len(iranEx.created)-1]
	if last.Method != "wss" || last.Name != "web2" || strings.Join(last.Ports, " ") != "443 8443=80" || last.Profile != "turbo" {
		t.Fatalf("iran got %+v", last)
	}
}

// Iran removed its half, Kharej keeps refusing: the old settings stay, and the
// pair records only the half that is really left, so a retry can finish.
func TestEditKeepsTheOldSettingsWhenTheTunnelCannotBeRemoved(t *testing.T) {
	r := newRig(t)
	iranEx, khEx := newExec("iran"), newExec("kharej")
	iran := r.join("tehran", "10.0.0.1", iranEx)
	kh := r.join("frankfurt", "10.0.0.2", khEx)
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kh, Method: "tcp", Ports: []string{"443"}})
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	if _, err := r.hub.Deploy(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	khEx.mu.Lock()
	khEx.removeErr = errors.New("disk full")
	khEx.mu.Unlock()
	q, err := r.hub.EditPair(ctx, p.ID, hub.PairSpec{Name: "web", Iran: iran, Kharej: kh, Method: "wss", Ports: []string{"443"}})
	if err == nil || !strings.Contains(q.LastError, "edit not applied") {
		t.Fatalf("want the edit refused, got %v / %+v", err, q)
	}
	if q.Method != "tcp" || q.State != hub.StateFailed || q.IranTunnel != "" || q.KharejTunnel == "" || strings.Contains(q.LastError, "keeps running") {
		t.Fatalf("a refused edit must keep the old settings and record what is left: %+v", q)
	}
	khEx.mu.Lock()
	khEx.removeErr = nil
	khEx.mu.Unlock()
	if q, err = r.hub.Deploy(ctx, p.ID); err != nil || q.State != hub.StateHealthy || q.Method != "tcp" {
		t.Fatalf("redeploy once the server is fine again: %v %+v", err, q)
	}
}

// Neither server removed anything: the running tunnel is left alone.
func TestEditLeavesTheTunnelAloneWhenNoServerRemovesIt(t *testing.T) {
	r := newRig(t)
	iranEx, khEx := newExec("iran"), newExec("kharej")
	iran, kh := r.join("tehran", "10.0.0.1", iranEx), r.join("frankfurt", "10.0.0.2", khEx)
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kh, Method: "tcp", Ports: []string{"443"}})
	if _, err := r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	for _, ex := range []*fakeExec{iranEx, khEx} {
		ex.mu.Lock()
		ex.removeErr = errors.New("disk full")
		ex.mu.Unlock()
	}
	q, err := r.hub.EditPair(r.ctx, p.ID, hub.PairSpec{Name: "web", Iran: iran, Kharej: kh, Method: "wss", Ports: []string{"443"}})
	if err == nil || !strings.Contains(err.Error(), "left as it is") || q.Method != "tcp" || q.IranTunnel == "" || q.KharejTunnel == "" {
		t.Fatalf("err=%v pair=%+v", err, q)
	}
	if len(iranEx.created) != 1 || len(khEx.imported) != 1 {
		t.Fatalf("the tunnel was rebuilt: created %d imported %d", len(iranEx.created), len(khEx.imported))
	}
}

func TestEditValidation(t *testing.T) {
	gr := newGroupRig(t)
	a := gr.deployedPair(t, "de", gr.k1, "tcp")
	b := gr.deployedPair(t, "fi", gr.k2, "tcp")
	ctx, cancel := context.WithTimeout(gr.ctx, 30*time.Second)
	defer cancel()
	if _, err := gr.hub.EditPair(ctx, a.ID, hub.PairSpec{Name: "fi", Iran: gr.iran, Kharej: gr.k1, Method: "tcp"}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate name: %v", err)
	}
	if _, err := gr.hub.EditPair(ctx, a.ID, hub.PairSpec{Name: "trial", Iran: gr.iran, Kharej: gr.k1, Method: "tcp"}); err == nil {
		t.Fatal("the trial name is reserved")
	}
	g, err := gr.hub.PutGroup("", hub.GroupSpec{Name: "web", Iran: gr.iran, Port: 8443, Members: []hub.GroupMemberSpec{{Pair: b.ID, Target: 443}}})
	if err != nil {
		t.Fatal(err)
	}
	_ = g
	if _, err := gr.hub.EditPair(ctx, b.ID, hub.PairSpec{Name: "fi", Iran: gr.iran, Kharej: gr.k2, Method: "rathole", Ports: []string{"443"}}); err == nil || !strings.Contains(err.Error(), "group") {
		t.Fatalf("a group member cannot become an add-on: %v", err)
	}
	if _, err := gr.hub.EditPair(ctx, b.ID, hub.PairSpec{Name: "fi", Iran: gr.k1, Kharej: gr.k2, Method: "tcp"}); err == nil || !strings.Contains(err.Error(), "group") {
		t.Fatalf("a group member cannot move to another Iran server: %v", err)
	}
	// Unchanged spec: nothing is rebuilt.
	before := len(gr.iranEx.created)
	if _, err := gr.hub.EditPair(ctx, a.ID, a.PairSpec); err != nil || len(gr.iranEx.created) != before {
		t.Fatalf("no-op edit rebuilt the pair: %v", err)
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
