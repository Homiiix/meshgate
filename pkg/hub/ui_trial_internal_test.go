package hub

import (
	"regexp"
	"strings"
	"testing"
)

// The dashboard has its own copy of the test-tunnel name rule. When the two
// drifted apart, running test tunnels showed up among the owner's tunnels with
// working Edit and Delete buttons.
func TestDashboardRecognisesTestTunnelNames(t *testing.T) {
	page := string(indexHTML)
	m := regexp.MustCompile(`const isTrialPair=p=>p\.name==="trial"\|\|/(.+?)/\.test\(p\.name\)`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("isTrialPair not found in index.html")
	}
	ui := regexp.MustCompile(m[1])
	for i := 0; i < 50; i++ {
		if n := newTrialPairName(); !ui.MatchString(n) {
			t.Fatalf("the dashboard does not recognise the test tunnel name %q (rule %s)", n, m[1])
		}
	}
	for n, want := range map[string]bool{"tr-0a6f05d": true, "tr-0a6f0": true, "tr-0a6f": false, "tr-0a6f05": false, "tr-web": false, "xtr-0a6f0": false, "web": false} {
		if ui.MatchString(n) != want || trialNameRe.MatchString(n) != want {
			t.Errorf("%q: dashboard %v, hub %v, want %v", n, ui.MatchString(n), trialNameRe.MatchString(n), want)
		}
	}
	// One rule for every list: the overview used its own, older test.
	if strings.Contains(page, `p.name==='trial'&&`) {
		t.Error("a list still filters test tunnels by the old fixed name")
	}
}
