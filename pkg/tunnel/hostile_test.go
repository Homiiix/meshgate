package tunnel

import (
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

// The hub forwards owner-supplied names and ports to nodes, which write them
// into env files sourced by bash and into systemd unit names. Normalize is the
// only barrier, so pin it: hostile values are rejected or neutralised.
func TestNormalizeNeutralisesHostileHubInput(t *testing.T) {
	for _, name := range []string{`a"$(id)"`, "../../etc/x", "a;reboot", "a\nKIND=x", "web`id`"} {
		tc := catalog.TunnelConfig{Name: name, Role: "iran", Method: "gre", LocalIP: "198.51.100.1", RemoteIP: "203.0.113.5"}
		if err := Normalize(&tc, nil); err != nil {
			continue // rejected outright is fine
		}
		tc.Name = SanitizeName(tc.Name)
		if strings.ContainsAny(tc.Name, "\"'$`;/\\\n ") {
			t.Errorf("name %q became %q, still unsafe for shell/systemd", name, tc.Name)
		}
		if strings.ContainsAny(Unit(tc), "\"'$`;/\n ") {
			t.Errorf("unit name %q unsafe", Unit(tc))
		}
	}
	for _, p := range []string{"443; reboot", "$(id)", "70000", "0", "443=", "a=b", "1-2"} {
		tc := catalog.TunnelConfig{Name: "t", Role: "iran", Method: "tcp", LocalIP: "198.51.100.1", RemoteIP: "203.0.113.5", Ports: []string{p}}
		if err := Normalize(&tc, nil); err == nil {
			t.Errorf("forward %q accepted (env FORWARDS=%q)", p, strings.Join(tc.Ports, " "))
		}
	}
	tc := catalog.TunnelConfig{Name: "t", Role: "iran", Method: "frp", LocalIP: "198.51.100.1", RemoteIP: "203.0.113.5",
		Ports: []string{"443"}, ForwardHost: `127.0.0.1" ; reboot ; "`}
	if err := Normalize(&tc, nil); err == nil && strings.ContainsAny(tc.ForwardHost, "\"; ") {
		t.Errorf("forward host %q accepted", tc.ForwardHost)
	}
}
