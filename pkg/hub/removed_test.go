package hub_test

import (
	"strings"
	"testing"
	"time"

	"meshgate/pkg/hub"
)

// The servers no longer have the method of the old tunnel: a failed edit must
// not go back to it, and the owner can go on from the new settings.
func TestFailedEditDoesNotGoBackToARemovedMethod(t *testing.T) {
	defer hub.SetTestWindow(300 * time.Millisecond)()
	r := newRig(t)
	iranEx := &deadMethodExec{portExec: newPortExec("iran"), dead: "ipip"}
	iran, kharej := r.join("tehran", "10.0.0.1", iranEx), r.join("frankfurt", "10.0.0.2", newPortExec("kharej"))
	p, err := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"}})
	if err != nil {
		t.Fatal(err)
	}
	if p, err = r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	r.hub.SetMethodForTest(p.ID, "backhaul-anytls", "2.14.0")
	s := p.PairSpec
	s.Method = "ipip"
	q, err := r.hub.EditPair(r.ctx, p.ID, s)
	if err == nil || strings.Contains(err.Error(), "edit not applied") || q.Method != "ipip" || q.State != hub.StateDegraded || q.IranTunnel == "" || q.KharejTunnel == "" {
		t.Fatalf("err=%v pair=%+v", err, q)
	}
	s.Method = "gre"
	if q, err = r.hub.EditPair(r.ctx, p.ID, s); err != nil || q.State != hub.StateHealthy {
		t.Fatalf("the next edit: %v %+v", err, q)
	}
}

func TestHalfRemovedTunnelOfARemovedMethodCanBeEditedAgain(t *testing.T) {
	e := newEditRig(t)
	e.hub.SetMethodForTest(e.web.ID, "backhaul-anytls", "2.14.0")
	e.kharejEx.removeFail = 1
	s := e.web.PairSpec
	s.Ports = []string{"444"}
	p, err := e.hub.EditPair(e.ctx, e.web.ID, s)
	if err == nil || !strings.Contains(err.Error(), "one server still has it; try again") || p.State != hub.StateDegraded {
		t.Fatalf("err=%v pair=%+v", err, p)
	}
	if p, err = e.hub.EditPair(e.ctx, e.web.ID, s); err != nil || p.State != hub.StateHealthy || p.Method != "gre" {
		t.Fatalf("again: %v %+v", err, p)
	}
	e.wantRunning("web")
}

// Servers that still run the old version can take the old tunnel back.
func TestMethodIsGoneOnlyWhereTheVersionLacksIt(t *testing.T) {
	e := newEditRig(t)
	for _, c := range []struct {
		method, software string
		want             bool
	}{
		{"backhaul-anytls", "2.13.0", false},
		{"backhaul-anytls", "2.14.0-rc1", true},
		{"backhaul-anytls", "2.14.0", true},
		{"backhaul-anytls", "3.0.0", true},
		{"backhaul-wss", "2.14.0", false},
	} {
		e.hub.SetMethodForTest(e.web.ID, c.method, c.software)
		if got := e.hub.MethodGoneForTest(e.web.ID); got != c.want {
			t.Errorf("%s on %s: gone = %v", c.method, c.software, got)
		}
	}
}
