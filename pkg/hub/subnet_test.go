package hub_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/hub"
)

// subnetExec is a fake node that reports used 10.77.N subnets.
type subnetExec struct {
	*fakeExec
	used []int
	err  error
}

func (s *subnetExec) UsedSubnets() ([]int, error) {
	return append([]int(nil), s.used...), s.err
}

func TestDeployPicksSubnetFreeOnBothServers(t *testing.T) {
	r := newRig(t)
	iranEx := &subnetExec{fakeExec: newExec("iran"), used: []int{1, 2, 6}}
	kharejEx := &subnetExec{fakeExec: newExec("kharej"), used: []int{2, 3, 4}}
	iran := r.join("iran", "10.0.0.1", iranEx)
	kharej := r.join("kharej", "10.0.0.2", kharejEx)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "gre3", Iran: iran, Kharej: kharej, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if p, err = r.hub.Deploy(ctx, p.ID); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	iranEx.mu.Lock()
	created := append([]catalog.TunnelConfig(nil), iranEx.created...)
	iranEx.mu.Unlock()
	if len(created) != 1 || created[0].Index != 5 {
		t.Fatalf("iran create index = %+v, want 5 (1,2,3,4,6 are used on one side)", created)
	}
	kharejEx.mu.Lock()
	imported := kharejEx.imported
	kharejEx.mu.Unlock()
	if len(imported) != 1 || imported[0].Index != 5 {
		t.Fatalf("kharej import index = %+v, want 5", imported)
	}
}

func TestDeployFailsWhenNoSubnetIsFreeOnBothServers(t *testing.T) {
	r := newRig(t)
	all := make([]int, 250)
	for i := range all {
		all[i] = i + 1
	}
	iranEx := &subnetExec{fakeExec: newExec("iran"), used: all}
	kharejEx := &subnetExec{fakeExec: newExec("kharej")}
	iran := r.join("iran", "10.0.0.1", iranEx)
	kharej := r.join("kharej", "10.0.0.2", kharejEx)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "full", Iran: iran, Kharej: kharej, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if _, err := r.hub.Deploy(ctx, p.ID); err == nil || !strings.Contains(err.Error(), "no free 10.77 subnet") {
		t.Fatalf("deploy with all subnets used: %v", err)
	}
}

func TestDeployReportsSubnetQueryFailure(t *testing.T) {
	r := newRig(t)
	iranEx := &subnetExec{fakeExec: newExec("iran"), err: errors.New("state.json unreadable")}
	kharejEx := &subnetExec{fakeExec: newExec("kharej")}
	iran := r.join("iran", "10.0.0.1", iranEx)
	kharej := r.join("kharej", "10.0.0.2", kharejEx)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "bad", Iran: iran, Kharej: kharej, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if _, err := r.hub.Deploy(ctx, p.ID); err == nil || !strings.Contains(err.Error(), "state.json unreadable") {
		t.Fatalf("deploy with subnet query failure: %v", err)
	}
}
