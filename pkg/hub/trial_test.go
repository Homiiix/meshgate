package hub_test

import (
	"context"
	"testing"
	"time"

	"meshgate/pkg/hub"
)

func TestTrialDeploysTestsAndRemovesEachMethod(t *testing.T) {
	r := newRig(t)
	r.join("tehran", "10.0.0.1", &failMethodExec{fakeExec: newExec("iran"), method: "frp"})
	r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var got []hub.TrialResult
	err := r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"xray", "frp"}, Ports: []string{"443"}},
		func(t hub.TrialResult) { got = append(got, t) })
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].OK || got[1].OK || got[1].Error == "" {
		t.Fatalf("results = %+v", got)
	}
	if n := len(r.hub.Pairs()); n != 0 {
		t.Fatalf("%d trial pairs left behind", n)
	}
	if err := r.hub.Trial(ctx, hub.TrialRequest{Iran: "nowhere", Kharej: "frankfurt", Methods: []string{"xray"}}, func(hub.TrialResult) {}); err == nil {
		t.Fatal("unknown server accepted")
	}
}
