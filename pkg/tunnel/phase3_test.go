package tunnel

import (
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

// Phase 3 kernel methods: each must normalize to a config the kernel helper can
// build (keys, VNIs, ports, IPsec SAs), and both sides must agree on them.
func TestNewKernelMethodsNormalize(t *testing.T) {
	cases := []struct {
		method, local, remote string
		check                 func(t *testing.T, tc catalog.TunnelConfig, env string)
	}{
		{"erspan", "198.51.100.1", "203.0.113.5", func(t *testing.T, tc catalog.TunnelConfig, env string) {
			if tc.GREKey == 0 || tc.GREKey > 1023 {
				t.Fatalf("erspan session id (GRE key) %d, want 1-1023", tc.GREKey)
			}
		}},
		{"ip6erspan", "2001:db8::1", "2001:db8::2", func(t *testing.T, tc catalog.TunnelConfig, env string) {
			if tc.GREKey == 0 || tc.GREKey > 1023 {
				t.Fatalf("ip6erspan session id %d", tc.GREKey)
			}
		}},
		{"vti", "198.51.100.1", "203.0.113.5", func(t *testing.T, tc catalog.TunnelConfig, env string) {
			if tc.GREKey == 0 || !strings.Contains(env, "IPSEC_KEY_OUT=") || !strings.Contains(env, "IPSEC_SPI_IN=") {
				t.Fatalf("vti needs a mark key and IPsec SAs: key=%d env=%s", tc.GREKey, env)
			}
		}},
		{"vti6", "2001:db8::1", "2001:db8::2", func(t *testing.T, tc catalog.TunnelConfig, env string) {
			if tc.GREKey == 0 || !strings.Contains(env, "IPSEC_KEY_OUT=") {
				t.Fatalf("vti6 needs a mark key and IPsec SAs")
			}
		}},
		{"vxlan6", "2001:db8::1", "2001:db8::2", func(t *testing.T, tc catalog.TunnelConfig, env string) {
			if tc.VNI == 0 || tc.Port != 4789 {
				t.Fatalf("vxlan6 vni=%d port=%d", tc.VNI, tc.Port)
			}
		}},
		{"geneve6", "2001:db8::1", "2001:db8::2", func(t *testing.T, tc catalog.TunnelConfig, env string) {
			if tc.VNI == 0 || tc.Port != 6081 {
				t.Fatalf("geneve6 vni=%d port=%d", tc.VNI, tc.Port)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.method, func(t *testing.T) {
			m, ok := catalog.LookupMethod(c.method)
			if !ok || m.Legacy {
				t.Fatalf("method %q missing or legacy", c.method)
			}
			tc := catalog.TunnelConfig{Name: "t1", Role: "iran", Method: c.method, LocalIP: c.local, RemoteIP: c.remote}
			if err := Normalize(&tc, nil); err != nil {
				t.Fatalf("normalize: %v", err)
			}
			c.check(t, tc, Env(tc))
			// The Kharej side derived from the setup link must agree on every shared value.
			link, err := catalog.EncodeSetupLink(tc)
			if err != nil {
				t.Fatal(err)
			}
			k, err := catalog.DecodeSetupLink(link)
			if err != nil {
				t.Fatal(err)
			}
			k.LocalIP, k.RemoteIP = c.remote, c.local
			if err := Normalize(&k, nil); err != nil {
				t.Fatalf("kharej normalize: %v", err)
			}
			if k.GREKey != tc.GREKey || k.VNI != tc.VNI || k.Port != tc.Port {
				t.Fatalf("sides disagree: iran key=%d vni=%d port=%d, kharej key=%d vni=%d port=%d",
					tc.GREKey, tc.VNI, tc.Port, k.GREKey, k.VNI, k.Port)
			}
			if c.method == "vti" || c.method == "vti6" {
				ie, ke := Env(tc), Env(k)
				if envVal(ie, "IPSEC_KEY_OUT") != envVal(ke, "IPSEC_KEY_IN") || envVal(ie, "IPSEC_SPI_OUT") != envVal(ke, "IPSEC_SPI_IN") {
					t.Fatal("IPsec SAs do not mirror between the two sides")
				}
			}
			if tc.Reverse = true; Normalize(&tc, nil) == nil && m.IPv6Underlay {
				t.Fatalf("%s accepted reverse mode on an IPv6 underlay", c.method)
			}
		})
	}
}

func envVal(env, key string) string {
	for _, l := range strings.Split(env, "\n") {
		if v, ok := strings.CutPrefix(l, key+"="); ok {
			return v
		}
	}
	return ""
}
