package hub_test

import (
	"context"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// noLinkExec creates the tunnel but answers without a setup link.
type noLinkExec struct{ *fakeExec }

func (n *noLinkExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	r, err := n.fakeExec.Create(tc)
	r.Link = ""
	return r, err
}

// Forge re-review 5: a create that succeeded on the node but came back without
// a link must still be removed there.
func TestCreateWithoutLinkIsRemovedOnTheNode(t *testing.T) {
	r := newRig(t)
	iranEx := &noLinkExec{newExec("iran")}
	iran := r.join("tehran", "10.0.0.1", iranEx)
	kharej := r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	p, err := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	defer cancel()
	if _, err := r.hub.Deploy(ctx, p.ID); err == nil {
		t.Fatal("deploy without a setup link succeeded")
	}
	iranEx.mu.Lock()
	running := iranEx.running["web"]
	iranEx.mu.Unlock()
	if running {
		t.Fatal("tunnel created without a link was left running on Iran")
	}
}

// A cut-off import is removed under the name the Kharej node really gives it:
// an "ir-" pair is imported as "kh-" there.
func TestCutOffImportRemovesTheMirroredKharejName(t *testing.T) {
	defer hub.SetTrialInstallBudget(400 * time.Millisecond)()
	r := newRig(t)
	kharejEx := &slowImportExec{fakeExec: newExec("kharej"), delay: time.Second}
	iran := r.join("tehran", "10.0.0.1", newExec("iran"))
	kharej := r.join("frankfurt", "10.0.0.2", kharejEx)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "ir-web", Iran: iran, Kharej: kharej, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	defer cancel()
	_, _ = r.hub.DeployWithin(ctx, p.ID, 400*time.Millisecond, time.Second)
	kharejEx.mu.Lock()
	running := kharejEx.running["kh-web"]
	kharejEx.mu.Unlock()
	if running {
		t.Fatal(`cut-off import left "kh-web" running on Kharej (removed the wrong name)`)
	}
}
