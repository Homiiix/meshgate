package hub_test

import (
	"context"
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
