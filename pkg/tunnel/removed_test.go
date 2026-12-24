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

// The public Backhaul sends no PROXY header over ws and wss; it must not be
// ignored silently.
func TestRealClientIPOverBackhaul(t *testing.T) {
	for method, ok := range map[string]bool{"backhaul": true, "backhaul-tcpmux": true, "backhaul-wsmux": true, "backhaul-wssmux": true, "backhaul-ws": false, "backhaul-wss": false} {
		tc := catalog.TunnelConfig{Name: "t", Role: "iran", Method: method, LocalIP: "198.51.100.1", RemoteIP: "203.0.113.1", Ports: []string{"443"}, SendRealClientIP: true}
		if err := Normalize(&tc, nil); (err == nil) != ok {
			t.Errorf("%s: %v", method, err)
		}
	}
}
