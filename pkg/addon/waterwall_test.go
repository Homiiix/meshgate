package addon

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWaterwallRender(t *testing.T) {
	spec, _ := Lookup("waterwall")
	s := Side{Tunnel: "t", Port: 4000, Secret: strings.Repeat("ab", 32), RemoteIP: "203.0.113.1",
		ForwardHost: "127.0.0.1", Forwards: []Forward{{2053, 8443}, {443, 443}}}
	for _, role := range []string{"iran", "kharej"} {
		s.Role = role
		p, err := spec.Render(s)
		if err != nil {
			t.Fatal(err)
		}
		var core struct {
			Misc map[string]any `json:"misc"`
		}
		if err := json.Unmarshal(p.Files["core.json"], &core); err != nil {
			t.Fatal(err)
		}
		// Host tuning stays off: splice raises a system-wide fs.* limit.
		for _, k := range []string{"tcp-tune", "try-enabling-bbr", "splice"} {
			if core.Misc[k] != false {
				t.Errorf("%s: misc.%s = %v, want false", role, k, core.Misc[k])
			}
		}
		var cfg struct {
			Nodes []map[string]any `json:"nodes"`
		}
		if err := json.Unmarshal(p.Files["nodes.json"], &cfg); err != nil {
			t.Fatal(err)
		}
		ports := map[float64]bool{}
		for _, n := range cfg.Nodes {
			st, _ := n["settings"].(map[string]any)
			if pw, ok := st["password"].(string); ok && len(pw) > 32 {
				t.Errorf("%s: encryption password %d bytes, WaterWall allows 32", role, len(pw))
			}
			if (n["type"] == "TcpListener" && n["name"] != nil && strings.HasPrefix(n["name"].(string), "links")) || n["type"] == "TcpConnector" && strings.HasPrefix(n["name"].(string), "to-iran") {
				ports[st["port"].(float64)] = true
			}
		}
		// Two forwards -> TCP and UDP reverse ports 4000..4003.
		for _, want := range []float64{4000, 4001, 4002, 4003} {
			if !ports[want] {
				t.Errorf("%s: reverse port %v missing (have %v)", role, want, ports)
			}
		}
	}
}
