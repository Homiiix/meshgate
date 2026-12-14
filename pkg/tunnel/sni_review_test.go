package tunnel

import (
	"testing"

	"meshgate/pkg/catalog"
)

// Control probe for 33688d6: the SNI field must survive Normalize only for
// methods that declare TakesSNI (xray-reality), and a hostile SNI must still be
// refused for them.
func TestReviewSNISurvivesNormalizeOnlyForTakesSNI(t *testing.T) {
	base := func(method, sni string) catalog.TunnelConfig {
		return catalog.TunnelConfig{Name: "t1", Role: "kharej", Method: method,
			LocalIP: "198.51.100.2", RemoteIP: "203.0.113.1", Port: 7000, Ports: []string{"443"}, SNI: sni}
	}

	tc := base("xray-reality", "www.example.com")
	if err := Normalize(&tc, nil); err != nil {
		t.Fatalf("xray-reality with a valid SNI: %v", err)
	}
	if tc.SNI != "www.example.com" {
		t.Fatalf("xray-reality lost its SNI: %q", tc.SNI)
	}

	for _, m := range []string{"rathole", "passthrough-not-a-method", "frp"} {
		if _, ok := catalog.LookupMethod(m); !ok {
			continue
		}
		other := base(m, "www.example.com")
		if err := Normalize(&other, nil); err != nil {
			continue // refusing is fine too
		}
		if other.SNI != "" {
			t.Errorf("%s kept SNI %q although it does not declare TakesSNI", m, other.SNI)
		}
	}

	bad := base("xray-reality", `evil"}\n{"metrics":`)
	if err := Normalize(&bad, nil); err == nil && bad.SNI != "" {
		t.Fatalf("hostile SNI survived Normalize: %q", bad.SNI)
	}
}
