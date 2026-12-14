package addon

import (
	"strings"
	"testing"
)

func TestBackpackRender(t *testing.T) {
	for _, name := range BackpackMethods {
		spec, ok := Lookup(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		s := Side{Tunnel: "t", Port: 3081, Secret: strings.Repeat("ab", 32), RemoteIP: "203.0.113.1",
			ForwardHost: "127.0.0.1", Forwards: []Forward{{2053, 8443}, {443, 443}}}
		s.Role = "iran"
		p, err := spec.Render(s)
		if err != nil {
			t.Fatal(err)
		}
		iran := string(p.Files["tunnel.toml"])
		want := []string{"[server]", `bind_addr = "0.0.0.0:3081"`, `transport = "` + backpackTransports[name].transport + `"`,
			`peer_auth = "required"`, "web_port = 0", "skip_optz = true", "accept_udp = true",
			`ports = ["2053=127.0.0.1:8443", "443=127.0.0.1:443"]`}
		for _, w := range want {
			if !strings.Contains(iran, w) {
				t.Errorf("%s iran config lacks %q:\n%s", name, w, iran)
			}
		}
		s.Role = "kharej"
		p, _ = spec.Render(s)
		k := string(p.Files["tunnel.toml"])
		if !strings.Contains(k, `remote_addr = "203.0.113.1:3081"`) || strings.Contains(k, "ports =") || !strings.Contains(k, `peer_auth = "required"`) {
			t.Errorf("%s kharej config:\n%s", name, k)
		}
	}
}
