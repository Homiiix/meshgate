package addon

import (
	"os"
	"strings"
	"testing"
)

// Unit tests must not probe the host's routes or send packets to its gateway.
func TestMain(m *testing.M) {
	routeTo = func(string) (Route, error) {
		return Route{Dev: "eth0", Src: "192.0.2.1", NextHopMAC: "02:00:00:00:00:01"}, nil
	}
	os.Exit(m.Run())
}

func TestPaqetRenderAndFirewall(t *testing.T) {
	spec, _ := Lookup("paqet")
	s := Side{Tunnel: "my-t", Port: 9443, Secret: strings.Repeat("ab", 32), RemoteIP: "203.0.113.2",
		ForwardHost: "127.0.0.1", Forwards: []Forward{{2053, 8443}}}
	for _, role := range []string{"iran", "kharej"} {
		s.Role = role
		p, err := spec.Render(s)
		if err != nil {
			t.Fatal(err)
		}
		cfg := string(p.Files["paqet.yaml"])
		for _, w := range []string{`"interface": "eth0"`, `"addr": "192.0.2.1:9443"`, `"router_mac": "02:00:00:00:00:01"`, `"block": "aes-128-gcm"`} {
			if !strings.Contains(cfg, w) {
				t.Errorf("%s config lacks %s:\n%s", role, w, cfg)
			}
		}
		if len(p.RawTCP) != 1 || p.RawTCP[0] != 9443 {
			t.Errorf("%s RawTCP = %v", role, p.RawTCP)
		}
		if role == "iran" && (!strings.Contains(cfg, `"protocol": "udp"`) || !strings.Contains(cfg, `"addr": "203.0.113.2:9443"`)) {
			t.Errorf("iran client config:\n%s", cfg)
		}
	}
	r := fwRules("my-t", []int{9443})
	for _, w := range []string{"table inet meshgate_raw_my_t {", "delete table inet meshgate_raw_my_t",
		"tcp dport 9443 notrack", "tcp sport 9443 notrack", "tcp sport 9443 tcp flags & rst == rst drop"} {
		if !strings.Contains(r, w) {
			t.Errorf("rules lack %q:\n%s", w, r)
		}
	}
}
