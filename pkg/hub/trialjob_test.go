package hub_test

import (
	"testing"
	"time"

	"meshgate/pkg/hub"
)

func TestDashboardTrialJobRunsInBackgroundAndRanks(t *testing.T) {
	r := newRig(t)
	r.join("tehran", "10.0.0.1", &failMethodExec{fakeExec: newExec("iran"), method: "frp"})
	r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	if err := r.hub.StartTrial(hub.TrialRequest{Iran: "tehran", Kharej: "tehran"}); err == nil {
		t.Fatal("same server on both ends accepted")
	}
	if err := r.hub.StartTrial(hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"xray", "rathole", "frp"}, Ports: []string{"443"}}); err != nil {
		t.Fatal(err)
	}
	if err := r.hub.StartTrial(hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"xray"}}); err == nil {
		t.Fatal("second concurrent trial accepted")
	}
	deadline := time.Now().Add(30 * time.Second)
	var v *hub.TrialView
	for time.Now().Before(deadline) {
		if v = r.hub.TrialStatus(); v != nil && !v.Running {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if v == nil || v.Running || len(v.Results) != 3 || v.Total != 3 {
		t.Fatalf("trial did not finish: %+v", v)
	}
	if v.Best == "" || v.Best == "frp" {
		t.Fatalf("best = %q", v.Best)
	}
	if n := len(r.hub.Pairs()); n != 0 {
		t.Fatalf("%d trial pairs left behind", n)
	}
}
