package hub_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// conflictExec is a fake older node (no UsedSubnets) that rejects selected
// subnet indexes exactly like tunnel.Save/Import do.
type conflictExec struct {
	*fakeExec
	rejectCreate map[int]bool
	rejectImport map[int]bool
}

func (c *conflictExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	if tc.Index == 0 { // old Iran: NextIndex picks the smallest free index
		for idx := 1; idx <= 250; idx++ {
			if !c.rejectCreate[idx] {
				tc.Index = idx
				break
			}
		}
	}
	if c.rejectCreate[tc.Index] {
		return control.TunnelResult{}, fmt.Errorf("subnet index %d is already used by tunnel \"other\" (next free index: %d)", tc.Index, tc.Index+1)
	}
	return c.fakeExec.Create(tc)
}

func (c *conflictExec) Import(p control.ImportPayload) (control.TunnelResult, error) {
	tc, err := catalog.DecodeSetupLink(p.Link)
	if err != nil {
		return control.TunnelResult{}, err
	}
	if c.rejectImport[tc.Index] {
		return control.TunnelResult{}, fmt.Errorf("subnet index %d is already used by tunnel \"quic-test\" (next free index: %d)", tc.Index, tc.Index+1)
	}
	return c.fakeExec.Import(p)
}

func TestDeployRetriesSubnetConflictsOnOlderNodes(t *testing.T) {
	r := newRig(t)
	iranEx := &conflictExec{fakeExec: newExec("iran"), rejectCreate: map[int]bool{2: true}}
	kharejEx := &conflictExec{fakeExec: newExec("kharej"), rejectImport: map[int]bool{1: true}}
	iran := r.join("iran", "10.0.0.1", iranEx)
	kharej := r.join("kharej", "10.0.0.2", kharejEx)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "nfe", Iran: iran, Kharej: kharej, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	p, err = r.hub.Deploy(ctx, p.ID)
	if err != nil {
		t.Fatalf("deploy should retry subnet conflicts: %v", err)
	}
	if p.State != "healthy" {
		t.Fatalf("pair state = %q (%s), want healthy", p.State, p.LastError)
	}
	// First attempt (auto index 1) conflicts on Kharej: rollback, index 2
	// conflicts on Iran, index 3 succeeds on both.
	iranEx.mu.Lock()
	created := append([]catalog.TunnelConfig(nil), iranEx.created...)
	iranEx.mu.Unlock()
	if len(created) < 2 || created[len(created)-1].Index != 3 {
		t.Fatalf("iran created indexes = %+v, want last index 3", created)
	}
	kharejEx.mu.Lock()
	imported := append([]catalog.TunnelConfig(nil), kharejEx.imported...)
	kharejEx.mu.Unlock()
	if len(imported) != 1 || imported[0].Index != 3 {
		t.Fatalf("kharej imported = %+v, want only index 3", imported)
	}
}

func TestDeployRetriesSubnetConflictWithNewIranOldKharej(t *testing.T) {
	r := newRig(t)
	iranEx := &subnetExec{fakeExec: newExec("iran"), used: []int{1, 2}}
	kharejEx := &conflictExec{fakeExec: newExec("kharej"), rejectImport: map[int]bool{3: true}}
	iran := r.join("iran", "10.0.0.1", iranEx)
	kharej := r.join("kharej", "10.0.0.2", kharejEx)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "nfe", Iran: iran, Kharej: kharej, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if p, err = r.hub.Deploy(ctx, p.ID); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	// Skip Iran's 1,2 -> first try 3 rejected by Kharej -> retry 4.
	iranEx.mu.Lock()
	last := iranEx.created[len(iranEx.created)-1].Index
	iranEx.mu.Unlock()
	if last != 4 {
		t.Fatalf("final iran index = %d, want 4", last)
	}
}
