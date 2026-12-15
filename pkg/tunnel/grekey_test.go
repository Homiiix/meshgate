package tunnel

import (
	"strconv"
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

func TestSecondGREBetweenTheSameServersGetsAKeyBothSidesAgreeOn(t *testing.T) {
	quietRun(t)
	defer stubGRELinks(map[string][]greLink{
		"gre": {{Name: "mmm", Local: "192.0.2.10", Remote: "198.51.100.20"}}, // the owner's keyless GRE
	})()
	st := loadStore(t)
	tc := catalog.TunnelConfig{Name: "ir-two", Role: "iran", Method: "gre", LocalIP: "192.0.2.10", RemoteIP: "198.51.100.20", MTU: 1400}
	if err := Create(st, &tc); err != nil {
		t.Fatal(err)
	}
	if !tc.GREKeyed || tc.GREKey != greKeyFor(tc.Index) || tc.GREKey == 0 {
		t.Fatalf("second GRE between the same servers must be keyed: keyed=%v key=%d index=%d", tc.GREKeyed, tc.GREKey, tc.Index)
	}
	if env := Env(tc); !strings.Contains(env, `GRE_KEY="`+itoa(int(tc.GREKey))+`"`) {
		t.Fatalf("env lacks the key:\n%s", env)
	}
	link, err := catalog.EncodeSetupLink(tc)
	if err != nil {
		t.Fatal(err)
	}
	kc, err := catalog.DecodeSetupLink(link)
	if err != nil {
		t.Fatal(err)
	}
	kc.LocalIP, kc.RemoteIP = "198.51.100.20", "192.0.2.10"
	kst := loadStore(t)
	if err := Import(kst, &kc); err != nil {
		t.Fatal(err)
	}
	if kc.GREKey != tc.GREKey {
		t.Fatalf("kharej key %d, iran key %d: the tunnel would carry nothing", kc.GREKey, tc.GREKey)
	}
}

func TestGREStaysKeylessWhenNothingElseJoinsTheServers(t *testing.T) {
	quietRun(t)
	defer stubGRELinks(map[string][]greLink{
		"gre": {
			{Name: "other", Local: "192.0.2.10", Remote: "203.0.113.9"},                // another remote
			{Name: "keyed", Local: "192.0.2.10", Remote: "198.51.100.20", Keyed: true}, // keyed: no clash
			{Name: Dev("ir-one"), Local: "192.0.2.10", Remote: "198.51.100.20"},        // its own device (redeploy)
		},
		"gretap": {{Name: "tap", Local: "192.0.2.10", Remote: "198.51.100.20"}}, // other kind: no clash
	})()
	st := loadStore(t)
	tc := catalog.TunnelConfig{Name: "ir-one", Role: "iran", Method: "gre", LocalIP: "192.0.2.10", RemoteIP: "198.51.100.20", MTU: 1400}
	if err := Create(st, &tc); err != nil {
		t.Fatal(err)
	}
	if tc.GREKeyed || tc.GREKey != 0 {
		t.Fatalf("plain GRE must stay keyless (router compatibility): keyed=%v key=%d", tc.GREKeyed, tc.GREKey)
	}
}

func TestSecondGREAgainstAStoredKeylessTunnel(t *testing.T) {
	quietRun(t)
	defer stubGRELinks(nil)()
	st := loadStore(t)
	first := catalog.TunnelConfig{Name: "ir-a", Role: "iran", Method: "gre", LocalIP: "192.0.2.10", RemoteIP: "198.51.100.20", MTU: 1400}
	if err := Create(st, &first); err != nil {
		t.Fatal(err)
	}
	second := catalog.TunnelConfig{Name: "ir-b", Role: "iran", Method: "gre", LocalIP: "192.0.2.10", RemoteIP: "198.51.100.20", MTU: 1400}
	if err := Create(st, &second); err != nil {
		t.Fatal(err)
	}
	if first.GREKeyed || !second.GREKeyed || second.GREKey == 0 {
		t.Fatalf("first keyless, second keyed: first=%v/%d second=%v/%d", first.GREKeyed, first.GREKey, second.GREKeyed, second.GREKey)
	}
	// A third one gets a different key.
	third := catalog.TunnelConfig{Name: "ir-c", Role: "iran", Method: "gre", LocalIP: "192.0.2.10", RemoteIP: "198.51.100.20", MTU: 1400}
	if err := Create(st, &third); err != nil {
		t.Fatal(err)
	}
	if !third.GREKeyed || third.GREKey == second.GREKey {
		t.Fatalf("third must be keyed with its own key: %d vs %d", third.GREKey, second.GREKey)
	}
}

func TestXfrmIPsecRefusedNextToAnotherGRE(t *testing.T) {
	quietRun(t)
	defer stubGRELinks(map[string][]greLink{"gre": {{Name: "mmm", Local: "192.0.2.10", Remote: "198.51.100.20"}}})()
	st := loadStore(t)
	tc := catalog.TunnelConfig{Name: "ir-x", Role: "iran", Method: "xfrm-ipsec", LocalIP: "192.0.2.10", RemoteIP: "198.51.100.20", MTU: 1400}
	err := Create(st, &tc)
	if err == nil || !strings.Contains(err.Error(), "wireguard") {
		t.Fatalf("want a clear refusal pointing to wireguard/vti, got %v", err)
	}
}

func TestGREKeyedIsDroppedForMethodsThatDecideTheirOwnKey(t *testing.T) {
	tc := catalog.TunnelConfig{Name: "v", Role: "iran", Method: "vxlan", LocalIP: "192.0.2.10", RemoteIP: "198.51.100.20", MTU: 1400, GREKeyed: true}
	if err := Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
	if tc.GREKeyed || tc.GREKey != 0 {
		t.Fatalf("vxlan must not carry a GRE key: %+v", tc)
	}
}

func stubGRELinks(m map[string][]greLink) func() {
	old := hostGRELinks
	hostGRELinks = func(kind string) []greLink { return m[kind] }
	return func() { hostGRELinks = old }
}

func itoa(n int) string { return strconv.Itoa(n) }

func quietRun(t *testing.T) {
	orig := Run
	Run = func(string, ...string) (string, error) { return "", nil }
	t.Cleanup(func() { Run = orig })
}

func loadStore(t *testing.T) *catalog.Store {
	st, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}
