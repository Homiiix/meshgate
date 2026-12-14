package addon

import (
	"encoding/json"
	"strings"
	"testing"
)

func renderJSON(t *testing.T, name string, s Side) map[string]any {
	t.Helper()
	spec, ok := Lookup(name)
	if !ok {
		t.Fatalf("%s not registered", name)
	}
	p, err := spec.Render(s)
	if err != nil {
		t.Fatalf("%s/%s: %v", name, s.Role, err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(p.Files["config.json"], &cfg); err != nil {
		t.Fatalf("%s/%s: config is not JSON: %v", name, s.Role, err)
	}
	return cfg
}

func TestXrayConfigsAreClosed(t *testing.T) {
	base := Side{Tunnel: "t", Port: 3082, Secret: strings.Repeat("ab", 32), RemoteIP: "203.0.113.1",
		ForwardHost: "127.0.0.1", Forwards: []Forward{{2053, 8443}}, SNI: "www.example.com", Dir: "/run/x"}
	for _, name := range []string{"xray", "xray-reality"} {
		iran, kharej := base, base
		iran.Role, kharej.Role = "iran", "kharej"
		ic, kc := renderJSON(t, name, iran), renderJSON(t, name, kharej)

		// The first outbound is the default route: it must drop, on both sides,
		// so an authenticated peer can never use either server as a proxy.
		for side, c := range map[string]map[string]any{"iran": ic, "kharej": kc} {
			first := c["outbounds"].([]any)[0].(map[string]any)
			if first["protocol"] != "blackhole" {
				t.Errorf("%s %s: default outbound is %v, want blackhole", name, side, first["protocol"])
			}
		}
		// Kharej delivers only to the forwarded target ports, then blocks.
		svc := kc["outbounds"].([]any)[1].(map[string]any)
		rules := svc["settings"].(map[string]any)["finalRules"].([]any)
		allow, last := rules[0].(map[string]any), rules[len(rules)-1].(map[string]any)
		if allow["port"] != "8443" || last["action"] != "block" {
			t.Errorf("%s kharej finalRules = %v", name, rules)
		}
		// Both sides agree on the user id.
		ib := ic["inbounds"].([]any)[0].(map[string]any)
		iid := ib["settings"].(map[string]any)["clients"].([]any)[0].(map[string]any)["id"]
		kid := kc["outbounds"].([]any)[2].(map[string]any)["settings"].(map[string]any)["id"]
		if iid != kid || len(iid.(string)) != 36 {
			t.Errorf("%s ids differ or malformed: %v %v", name, iid, kid)
		}
	}
	// REALITY: client password must be the public half of the server key.
	priv, pub, sid, err := realityKeys(base.Secret)
	if err != nil || len(priv) != 43 || len(pub) != 43 || len(sid) != 16 || priv == pub {
		t.Fatalf("reality keys %q %q %q %v", priv, pub, sid, err)
	}
	noSNI := base
	noSNI.Role, noSNI.SNI = "iran", ""
	spec, _ := Lookup("xray-reality")
	if _, err := spec.Render(noSNI); err == nil {
		t.Error("xray-reality rendered without an SNI")
	}
}
