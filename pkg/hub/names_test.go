package hub_test

import (
	"strings"
	"testing"

	"meshgate/pkg/hub"
)

// Names the servers would refuse (or whose interfaces Linux would refuse)
// are refused when the tunnel is created, with the reason, not at deploy.
func TestPairNamesThatCannotDeployAreRefusedUpFront(t *testing.T) {
	r := newRig(t)
	iran := r.join("tehran", "10.0.0.1", newExec("iran"))
	kharej := r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	for _, c := range []struct {
		spec hub.PairSpec
		want string
	}{
		{hub.PairSpec{Name: "tehran-ber1", Method: "gre"}, "1-10 characters"},         // 11 characters
		{hub.PairSpec{Name: "web-backup", Method: "xgre-ip"}, "at most 8 characters"}, // mg-web-backup-x.3
		{hub.PairSpec{Name: "v6", Method: "sit", Ports: []string{"443"}}, "only IPv6"},
	} {
		c.spec.Iran, c.spec.Kharej = iran, kharej
		if _, err := r.hub.PutPair(c.spec); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s/%s: err=%v, want %q", c.spec.Name, c.spec.Method, err, c.want)
		}
	}
	if _, err := r.hub.PutPair(hub.PairSpec{Name: "web-bkp", Iran: iran, Kharej: kharej, Method: "xgre-ip"}); err != nil {
		t.Fatalf("an 8-character xgre-ip name must be accepted: %v", err)
	}
}
