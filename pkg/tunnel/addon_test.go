package tunnel

import (
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

// Add-on tools configure their forwards on both ends (e.g. frpc declares the
// proxies), so the Kharej side must keep the forwarded ports from the link.
func TestAddonKharejKeepsForwardedPorts(t *testing.T) {
	ir := catalog.TunnelConfig{Name: "t1", Role: "iran", Method: "frp", LocalIP: "198.51.100.1", RemoteIP: "203.0.113.5", Ports: []string{"2053=8443", "443"}}
	if err := Normalize(&ir, nil); err != nil {
		t.Fatal(err)
	}
	link, err := catalog.EncodeSetupLink(ir)
	if err != nil {
		t.Fatal(err)
	}
	k, err := catalog.DecodeSetupLink(link)
	if err != nil {
		t.Fatal(err)
	}
	k.LocalIP, k.RemoteIP = "203.0.113.5", "198.51.100.1"
	if err := Normalize(&k, nil); err != nil {
		t.Fatal(err)
	}
	if got := envVal(Env(k), "FORWARDS"); got != `"2053=8443 443"` {
		t.Fatalf("kharej FORWARDS = %s, want the iran ports", got)
	}
	if !strings.Contains(Env(k), `ADDON="1"`) || Unit(k) != "meshgate-engine@t1.service" {
		t.Fatalf("add-on must run under the engine unit with ADDON=1: unit %s", Unit(k))
	}
	// Built-in methods keep the old behaviour: ports live on the iran side only.
	g := catalog.TunnelConfig{Name: "t2", Role: "kharej", Method: "tcp", LocalIP: "203.0.113.5", RemoteIP: "198.51.100.1", Ports: []string{"443"}}
	if err := Normalize(&g, nil); err != nil {
		t.Fatal(err)
	}
	if len(g.Ports) != 0 {
		t.Fatalf("built-in kharej kept ports %v", g.Ports)
	}
}
