package hub_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/hub"
)

// Redeploy is the key-rotation path: every tool key, certificate and token is
// derived from the tunnel secret, so a leaked secret is retired by redeploying.
// That only holds if the hub never sends a secret (each create mints a fresh
// one on the Iran node), the Kharej side receives the new one, and the old
// tunnel is removed from both servers first.
func TestRedeployRotatesTheTunnelSecret(t *testing.T) {
	r := newRig(t)
	iranEx, kharejEx := newExec("iran"), newExec("kharej")
	iran := r.join("tehran", "10.0.0.1", iranEx)
	kharej := r.join("frankfurt", "10.0.0.2", kharejEx)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "xray", Ports: []string{"443"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		if p, err = r.hub.Deploy(ctx, p.ID); err != nil || p.State != hub.StateHealthy {
			t.Fatalf("deploy %d: %v %+v", i, err, p)
		}
	}
	iranEx.mu.Lock()
	defer iranEx.mu.Unlock()
	kharejEx.mu.Lock()
	defer kharejEx.mu.Unlock()
	for i, tok := range iranEx.sent {
		if tok != "" {
			t.Errorf("create %d: hub sent secret %q; the node must mint a fresh one", i, tok)
		}
	}
	if len(kharejEx.imported) != 2 || kharejEx.imported[0].Token == kharejEx.imported[1].Token {
		t.Fatalf("kharej did not receive a new secret on redeploy: %+v", kharejEx.imported)
	}
	if len(iranEx.removed) == 0 || len(kharejEx.removed) == 0 {
		t.Fatalf("old tunnel not removed before redeploy: iran=%v kharej=%v", iranEx.removed, kharejEx.removed)
	}
}

// If the old generation cannot be removed, rotation must not proceed: a new
// tunnel next to a still-running old one would leave the retired secret live.
func TestRedeployStopsWhenTheOldTunnelCannotBeRemoved(t *testing.T) {
	r := newRig(t)
	iranEx, kharejEx := newExec("iran"), newExec("kharej")
	iran := r.join("tehran", "10.0.0.1", iranEx)
	kharej := r.join("frankfurt", "10.0.0.2", kharejEx)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "xray", Ports: []string{"443"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	defer cancel()
	if _, err := r.hub.Deploy(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	kharejEx.mu.Lock()
	kharejEx.removeErr = errors.New("disk full")
	kharejEx.mu.Unlock()
	got, err := r.hub.Deploy(ctx, p.ID)
	if err == nil || !strings.Contains(err.Error(), "could not remove the previous tunnel") {
		t.Fatalf("redeploy err = %v, want a teardown failure", err)
	}
	iranEx.mu.Lock()
	defer iranEx.mu.Unlock()
	kharejEx.mu.Lock()
	defer kharejEx.mu.Unlock()
	if len(iranEx.created) != 1 || len(kharejEx.imported) != 1 {
		t.Fatalf("a new generation was created despite the failed teardown: created=%d imported=%d", len(iranEx.created), len(kharejEx.imported))
	}
	if got.KharejTunnel == "" {
		t.Fatal("pair forgot the old Kharej tunnel it could not remove")
	}
}
