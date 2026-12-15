package tunnel

import (
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

func TestSITAndIPIPFamiliesSwitchToKeyedGRECarrierOnCollision(t *testing.T) {
	for _, tc := range []struct {
		name, hostKind, method string
	}{
		{"external sit blocks sit", "sit", "sit"},
		{"external sit blocks 6to4", "sit", "6to4"},
		{"external sit blocks 6to4-gre", "sit", "6to4-gre"},
		{"external ipip blocks ipip", "ipip", "ipip"},
		{"external ipip blocks gue-ipip", "ipip", "gue-ipip"},
		{"external ip6tnl blocks ipip6", "ip6tnl", "ipip6"},
		{"external ip6tnl blocks ip6ip6", "ip6tnl", "ip6ip6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			quietRun(t)
			local, remote := "192.0.2.10", "198.51.100.20"
			if m, _ := catalog.LookupMethod(tc.method); m.IPv6Underlay {
				local, remote = "2001:db8::10", "2001:db8::20"
			}
			defer stubGRELinks(map[string][]greLink{
				tc.hostKind: {{Name: "owner", Local: local, Remote: remote}},
			})()
			st := loadStore(t)
			c := catalog.TunnelConfig{Name: "ir-second", Role: "iran", Method: tc.method, LocalIP: local, RemoteIP: remote, MTU: 1400}
			if err := Create(st, &c); err != nil {
				t.Fatal(err)
			}
			if !c.GREKeyed || c.GREKey == 0 {
				t.Fatalf("%s alongside a keyless %s must use a keyed GRE carrier: keyed=%v key=%d", tc.method, tc.hostKind, c.GREKeyed, c.GREKey)
			}
			if env := Env(c); !strings.Contains(env, `GRE_KEY="`+itoa(int(c.GREKey))+`"`) {
				t.Fatalf("env lacks the key:\n%s", env)
			}
			link, err := catalog.EncodeSetupLink(c)
			if err != nil {
				t.Fatal(err)
			}
			kc, err := catalog.DecodeSetupLink(link)
			if err != nil {
				t.Fatal(err)
			}
			kc.LocalIP, kc.RemoteIP = remote, local
			kst := loadStore(t)
			if err := Import(kst, &kc); err != nil {
				t.Fatal(err)
			}
			if !kc.GREKeyed || kc.GREKey != c.GREKey {
				t.Fatalf("kharej must keep the same keyed carrier: keyed=%v key=%d, want %d", kc.GREKeyed, kc.GREKey, c.GREKey)
			}
		})
	}
}

func TestSecondSITOrIPIPTunnelGetsAKeyedCarrier(t *testing.T) {
	for _, test := range []struct {
		first, second string
	}{
		{"6to4", "6to4"},
		{"6to4", "sit"},
		{"sit", "6to4-gre"},
		{"ipip", "ipip"},
		{"ipip", "gue-ipip"},
		{"ipip6", "ipip6"},
	} {
		t.Run(test.first+" then "+test.second, func(t *testing.T) {
			quietRun(t)
			defer stubGRELinks(nil)()
			st := loadStore(t)
			local, remote := "192.0.2.10", "198.51.100.20"
			if m, _ := catalog.LookupMethod(test.first); m.IPv6Underlay {
				local, remote = "2001:db8::10", "2001:db8::20"
			}
			a := catalog.TunnelConfig{Name: "ir-first", Role: "iran", Method: test.first, LocalIP: local, RemoteIP: remote, MTU: 1400}
			if err := Create(st, &a); err != nil {
				t.Fatal(err)
			}
			if a.GREKeyed || a.GREKey != 0 {
				t.Fatalf("the first %s must stay keyless: %+v", test.first, a)
			}
			b := catalog.TunnelConfig{Name: "ir-second", Role: "iran", Method: test.second, LocalIP: local, RemoteIP: remote, MTU: 1400}
			if err := Create(st, &b); err != nil {
				t.Fatal(err)
			}
			if !b.GREKeyed || b.GREKey == 0 || b.GREKey == a.GREKey {
				t.Fatalf("the second %s next to %s must get its own key: %+v", test.second, test.first, b)
			}
		})
	}
}

func Test6to4StaysKeylessNextToAPlainGRE(t *testing.T) {
	quietRun(t)
	defer stubGRELinks(map[string][]greLink{
		"gre": {{Name: "own-gre", Local: "192.0.2.10", Remote: "198.51.100.20"}},
	})()
	st := loadStore(t)
	c := catalog.TunnelConfig{Name: "web", Role: "iran", Method: "6to4", LocalIP: "192.0.2.10", RemoteIP: "198.51.100.20", MTU: 1400}
	if err := Create(st, &c); err != nil {
		t.Fatal(err)
	}
	if c.GREKeyed || c.GREKey != 0 {
		t.Fatalf("6to4 does not collide with a plain GRE and must stay raw: %+v", c)
	}
}
