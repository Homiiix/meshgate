package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/hub"
)

func TestMethodFilters(t *testing.T) {
	dir := cliHub(t)
	list := func(args ...string) []methodInfo {
		t.Helper()
		code, out := mg(t, dir, append([]string{"methods", "-json"}, args...)...)
		var ms []methodInfo
		if code != 0 || json.Unmarshal([]byte(out), &ms) != nil {
			t.Fatalf("methods %v: exit %d %q", args, code, out)
		}
		return ms
	}
	all := list()
	for _, goal := range []string{"ports", "ip", "ethernet", "gaming", "addons"} {
		var wantNames, gotNames []string
		for _, m := range all {
			if map[string]bool{
				"ports": m.Groupable, "ethernet": m.Family == "L2-Direct", "addons": m.Family == "Add-on",
				"gaming": m.Family == "Gaming", "ip": !m.Groupable && contains([]string{"L3-Direct", "UDP-Crypt", "Stealth", "Gaming"}, m.Family),
			}[goal] {
				wantNames = append(wantNames, m.Name)
			}
		}
		for _, m := range list("-goal", goal) {
			gotNames = append(gotNames, m.Name)
		}
		if len(gotNames) == 0 || strings.Join(gotNames, ",") != strings.Join(wantNames, ",") {
			t.Fatalf("%s: %v, want %v", goal, gotNames, wantNames)
		}
	}
	ms := list("-goal", "ip", "-family", "l3-direct", "-search", "WIREGUARD", "-encrypted")
	if len(ms) != 1 || ms[0].Name != "wireguard" || !ms[0].Encrypted {
		t.Fatalf("combined filters: %v", ms)
	}
	if len(list("-goal", "ethernet", "-search", "game-kcp")) != 0 || len(list("-family", "L3-Direct", "-encrypted", "-search", "gre")) == len(list("-family", "L3-Direct", "-search", "gre")) {
		t.Fatal("filters must exclude non-matches")
	}
	code, out := mg(t, dir, "methods", "-family", "missing", "-json")
	if code != 0 || strings.TrimSpace(out) != "null" {
		t.Fatalf("legacy empty family JSON: %q", out)
	}
	code, out = mg(t, dir, "methods", "-goal", "typo")
	want(t, code, out, 2, "-goal")
	code, out = mg(t, dir, "methods", "-v", "-goal", "ports", "-search", "game-kcp")
	want(t, code, out, 0, "game-kcp")
	code, out = mg(t, dir, "__complete", "methods", "-goal")
	want(t, code, out, 0, "ports", "ip", "ethernet", "gaming", "addons")
	code, out = mg(t, dir, "help")
	want(t, code, out, 0, "-goal", "-search", "-encrypted")
}

func TestBestUsesCompletedRouteAndCatalog(t *testing.T) {
	r := &hub.Recommendation{Primary: "gre", Backup: "wireguard", BackupBuiltIn: true}
	trial := &hub.TrialView{Iran: "a", Kharej: "b", Finished: time.Now(), Recommend: r}
	s := &apiState{LastTrials: map[string]*hub.TrialView{"a|b": trial}, Methods: []methodInfo{
		{Name: "gre", Backups: []string{"wireguard", "removed"}}, {Name: "wireguard"}, {Name: "tcp"},
	}}
	for _, tc := range []struct {
		backup  string
		builtin bool
		want    string
	}{
		{"wireguard", true, "wireguard"}, {"wireguard", false, ""}, {"tcp", true, ""}, {"removed", true, ""},
	} {
		r.Backup, r.BackupBuiltIn = tc.backup, tc.builtin
		if p, b, err := best(s, "a", "b"); err != nil || p != "gre" || b != tc.want {
			t.Fatalf("%+v: %q %q %v", tc, p, b, err)
		}
	}
	for _, change := range []func(*hub.TrialView){
		func(v *hub.TrialView) { v.Running = true }, func(v *hub.TrialView) { v.Finished = time.Time{} },
		func(v *hub.TrialView) { v.Iran, v.Kharej = "b", "a" }, func(v *hub.TrialView) { v.Recommend = &hub.Recommendation{Primary: "missing"} },
	} {
		v := *trial
		change(&v)
		s.LastTrials["a|b"] = &v
		if _, _, err := best(s, "a", "b"); err == nil {
			t.Fatalf("accepted invalid trial %+v", v)
		}
	}
}
