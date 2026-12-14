package tunnel

import (
	"regexp"
	"testing"

	"meshgate/pkg/catalog"
)

// Node half of key rotation: a create without a secret always mints a fresh
// 256-bit one, so a hub redeploy can never resurrect a leaked secret.
func TestNormalizeMintsAFreshSecretWhenNoneIsGiven(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		tc := catalog.TunnelConfig{Name: "web", Role: "iran", Method: "xray", LocalIP: "192.0.2.1", RemoteIP: "192.0.2.2", Ports: []string{"443"}}
		if err := Normalize(&tc, nil); err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(tc.Token) {
			t.Fatalf("token %q is not 64 hex chars", tc.Token)
		}
		if seen[tc.Token] {
			t.Fatalf("token repeated after %d creates", i)
		}
		seen[tc.Token] = true
	}
}
