package hub_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// speedExec is an Iran node that measures speed: rates per method.
type speedExec struct {
	*fakeExec
	mu     sync.Mutex
	rates  map[string][2]float64 // method -> up, down Mbps
	detail map[string]string
	asked  []control.SpeedPayload
}

func newSpeedExec(rates map[string][2]float64) *speedExec {
	return &speedExec{fakeExec: newExec("iran"), rates: rates, detail: map[string]string{}}
}

func (s *speedExec) methodOf(name string) string {
	s.fakeExec.mu.Lock()
	defer s.fakeExec.mu.Unlock()
	for _, tc := range s.created {
		if tc.Name == name {
			return tc.Method
		}
	}
	return ""
}

func (s *speedExec) Speed(_ context.Context, p control.SpeedPayload) (control.SpeedResult, error) {
	m := s.methodOf(p.Name)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, p)
	r := s.rates[m]
	d := s.detail[m]
	return control.SpeedResult{UpMbps: r[0], DownMbps: r[1], UpBytes: p.Bytes, DownBytes: p.Bytes, Complete: d == "",
		Measured: !strings.Contains(d, "not reachable"), Detail: d}, nil
}

func TestTrialMeasuresSpeedFlagsSlowMethodsAndRanksFastFirst(t *testing.T) {
	r := newRig(t)
	iran := newSpeedExec(map[string][2]float64{
		"gre":       {120, 900}, // upload too slow
		"wireguard": {600, 650},
		"tcp":       {400, 420},
	})
	r.join("tehran", "10.0.0.1", iran)
	r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	ctx, cancel := context.WithTimeout(r.ctx, 60*time.Second)
	defer cancel()
	var got []hub.TrialResult
	if err := r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"gre", "wireguard", "tcp"}},
		func(x hub.TrialResult) { got = append(got, x) }); err != nil {
		t.Fatal(err)
	}
	by := map[string]hub.TrialResult{}
	for _, x := range got {
		if !x.OK || x.Speed == nil {
			t.Fatalf("%s: no speed measured: %+v", x.Method, x)
		}
		by[x.Method] = x
	}
	if !by["gre"].Speed.Slow || by["wireguard"].Speed.Slow || by["tcp"].Speed.Slow {
		t.Fatalf("slow flags wrong: gre=%+v wg=%+v tcp=%+v", by["gre"].Speed, by["wireguard"].Speed, by["tcp"].Speed)
	}
	if s := by["wireguard"].Speed; s.UpMbps != 600 || s.DownMbps != 650 {
		t.Fatalf("rates not kept: %+v", s)
	}
	iran.mu.Lock()
	asked := append([]control.SpeedPayload(nil), iran.asked...)
	iran.mu.Unlock()
	if len(asked) != 3 || asked[0].Bytes != 100<<20 {
		t.Fatalf("speed requests: %+v", asked)
	}
	ranked := hub.RankTrial(got)
	if ranked[0].Method != "wireguard" || ranked[1].Method != "tcp" || ranked[2].Method != "gre" {
		t.Fatalf("ranking: %s, %s, %s", ranked[0].Method, ranked[1].Method, ranked[2].Method)
	}
}

// A node that cannot measure speed leaves the result unmeasured (not slow),
// with a plain reason; the method still works.
func TestTrialSpeedOnAnOlderNodeIsExplained(t *testing.T) {
	r := newRig(t)
	r.join("tehran", "10.0.0.1", newExec("iran")) // no Speed
	r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var got []hub.TrialResult
	_ = r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"gre"}},
		func(x hub.TrialResult) { got = append(got, x) })
	if len(got) != 1 || !got[0].OK || got[0].Speed == nil || got[0].Speed.Slow || !strings.Contains(got[0].Speed.Error, "update") {
		t.Fatalf("result: %+v speed=%+v", got, got[0].Speed)
	}
}

// A direction that moved nothing is the worst kind of slow.
func TestSpeedFailureInOneDirectionIsSlow(t *testing.T) {
	r := newRig(t)
	iran := newSpeedExec(map[string][2]float64{"udp": {500, 0}})
	iran.detail["udp"] = "download: no data moved within 8s"
	r.join("tehran", "10.0.0.1", iran)
	r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var got []hub.TrialResult
	_ = r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"udp"}},
		func(x hub.TrialResult) { got = append(got, x) })
	if len(got) != 1 || got[0].Speed == nil || !got[0].Speed.Slow || !strings.Contains(got[0].Speed.Error, "no data") {
		t.Fatalf("result: %+v", got)
	}
}

// A test that could not run (responder unreachable) is not a slow tunnel.
func TestSpeedThatCouldNotRunIsNotSlow(t *testing.T) {
	r := newRig(t)
	iran := newSpeedExec(map[string][2]float64{})
	iran.detail["faketcp"] = "speed test responder not reachable through the tunnel: connection refused"
	r.join("tehran", "10.0.0.1", iran)
	r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var got []hub.TrialResult
	_ = r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"faketcp"}},
		func(x hub.TrialResult) { got = append(got, x) })
	if len(got) != 1 || got[0].Speed == nil || got[0].Speed.Slow || got[0].Speed.Measured || got[0].Speed.Error == "" {
		t.Fatalf("result: %+v speed=%+v", got, got[0].Speed)
	}
}

// The Test button measures speed too and keeps it on the tunnel.
func TestPairTestStoresSpeed(t *testing.T) {
	r := newRig(t)
	iran := newSpeedExec(map[string][2]float64{"gre": {150, 140}})
	a := r.join("tehran", "10.0.0.1", iran)
	b := r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	p, err := r.hub.PutPair(hub.PairSpec{Name: "p1", Iran: a, Kharej: b, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.hub.Deploy(r.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	got, err := r.hub.Test(r.ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Speed == nil || !got.Speed.Slow || got.Speed.UpMbps != 150 || got.State != hub.StateHealthy {
		t.Fatalf("pair after test: state=%s speed=%+v", got.State, got.Speed)
	}
}
