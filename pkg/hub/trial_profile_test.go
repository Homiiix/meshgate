package hub_test

import (
	"context"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/hub"
)

// Engine-carried methods are trialled at HYPER so the speed test measures the
// method at full speed and an AUTO boost cannot restart the engine in the
// middle of that test; kernel methods keep AUTO, because HYPER would switch
// their direct carrier on and trial a different data path.
func TestTrialMeasuresUserspaceMethodsAtHyper(t *testing.T) {
	r := newRig(t)
	iran := newExec("iran")
	kharej := newExec("kharej")
	r.join("tehran", "10.0.0.1", iran)
	r.join("frankfurt", "10.0.0.2", kharej)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var got []hub.TrialResult
	err := r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"tcp", "gre"}, Ports: []string{"40080"}},
		func(t hub.TrialResult) { got = append(got, t) })
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].OK || !got[1].OK {
		t.Fatalf("results = %+v", got)
	}
	iran.mu.Lock()
	defer iran.mu.Unlock()
	want := map[string]string{"tcp": catalog.ProfileHyper, "gre": catalog.ProfileAuto}
	for _, tc := range iran.created {
		p, ok := want[tc.Method]
		if !ok {
			continue
		}
		if tc.Profile != p {
			t.Fatalf("%s trial profile = %q, want %q", tc.Method, tc.Profile, p)
		}
		delete(want, tc.Method)
	}
	if len(want) != 0 {
		t.Fatalf("methods not created by the trial: %v", want)
	}
}
