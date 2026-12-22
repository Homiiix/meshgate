package hub_test

import (
	"context"
	"testing"
	"time"

	"meshgate/pkg/hub"
)

func TestLastTrialIsSavedPerPairAndExplained(t *testing.T) {
	r := newRig(t)
	r.join("tehran", "10.0.0.1", &failMethodExec{fakeExec: newExec("iran"), method: "frp"})
	r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	if err := r.hub.StartTrial(hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"xray", "frp"}, Ports: []string{"443"}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) && len(r.hub.LastTrials()) == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	lt := r.hub.LastTrials()
	if len(lt) != 1 {
		t.Fatalf("last trials: %v", lt)
	}
	for _, v := range lt {
		if v.Running || v.Finished.IsZero() || len(v.Results) != 2 || v.Recommend == nil || v.Recommend.Primary != "xray" {
			t.Fatalf("%+v", v)
		}
		if len(v.Results[0].Advice.Pros) == 0 || v.Results[1].Reason == "" {
			t.Fatalf("results not explained: %+v", v.Results)
		}
	}
}

func TestBackupMethodIsValidatedAndDeployed(t *testing.T) {
	r := newRig(t)
	iranEx := newExec("iran")
	iran := r.join("tehran", "10.0.0.1", iranEx)
	kharej := r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	if _, err := r.hub.PutPair(hub.PairSpec{Name: "a", Iran: iran, Kharej: kharej, Method: "gre", BackupMethod: "wss"}); err == nil {
		t.Fatal("port-forward backup accepted for a packet tunnel")
	}
	if _, err := r.hub.PutPair(hub.PairSpec{Name: "b", Iran: iran, Kharej: kharej, Method: "gre", BackupMethod: "rathole"}); err == nil {
		t.Fatal("add-on backup accepted")
	}
	p, err := r.hub.PutPair(hub.PairSpec{Name: "c", Iran: iran, Kharej: kharej, Method: "tcp", Ports: []string{"443"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	defer cancel()
	if p, err = r.hub.SetBackupMethod(ctx, p.ID, "wss"); err != nil || p.BackupMethod != "wss" {
		t.Fatalf("%v %+v", err, p)
	}
	iranEx.mu.Lock()
	defer iranEx.mu.Unlock()
	if n := len(iranEx.created); n == 0 || iranEx.created[n-1].BackupMethod != "wss" {
		t.Fatalf("backup not sent to the server: %+v", iranEx.created)
	}
}
