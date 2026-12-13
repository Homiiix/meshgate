package tunnel

import (
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

// TestForwardHostValidation pins the rule that a loopback bind scope only makes
// sense for the interface-less transports, where the engine owns the listener.
func TestForwardHostValidation(t *testing.T) {
	base := catalog.TunnelConfig{
		Name: "m1", Role: "iran", Method: "tcp", LocalIP: "192.0.2.1",
		RemoteIP: "198.51.100.1", Port: 3101, Ports: []string{"443=443"},
	}
	ok := base
	ok.ForwardHost = "127.0.0.1"
	if err := Normalize(&ok, nil); err != nil {
		t.Fatalf("loopback bind on an L4 method rejected: %v", err)
	}
	if ok.ForwardHost != "127.0.0.1" {
		t.Fatalf("ForwardHost = %q", ok.ForwardHost)
	}

	bad := base
	bad.ForwardHost = "not-an-ip"
	if err := Normalize(&bad, nil); err == nil || !strings.Contains(err.Error(), "not an IP") {
		t.Fatalf("accepted a non-IP bind address: %v", err)
	}

	// A kernel tunnel has no engine listener to bind, so the option is refused
	// rather than silently ignored.
	kernel := catalog.TunnelConfig{
		Name: "k1", Role: "iran", Method: "gre", LocalIP: "192.0.2.1",
		RemoteIP: "198.51.100.1", ForwardHost: "127.0.0.1",
	}
	if err := Normalize(&kernel, nil); err == nil || !strings.Contains(err.Error(), "Layer-4") {
		t.Fatalf("accepted a bind scope on a kernel method: %v", err)
	}
}
