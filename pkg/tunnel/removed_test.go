package tunnel

import (
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

// A tunnel saved by an older version with a method that is gone ran in the
// engine: its logs and state are found there, and an edit says what happened.
func TestTunnelWithARemovedMethod(t *testing.T) {
	tc := catalog.TunnelConfig{Name: "old", Role: "iran", Method: "backhaul-anytls", RemoteIP: "203.0.113.1", Port: 24001}
	if got := Unit(tc); got != "meshgate-engine@old.service" {
		t.Errorf("unit = %s", got)
	}
	if err := Normalize(&tc, nil); err == nil || !strings.Contains(err.Error(), "removed in MeshGate 2.14.0") {
		t.Errorf("normalize: %v", err)
	}
}
