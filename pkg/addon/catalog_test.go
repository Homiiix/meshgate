package addon

import (
	"testing"

	"meshgate/pkg/catalog"
)

// Every add-on method in the catalog has a pinned spec for both server
// architectures, and every spec is offered in the catalog.
func TestCatalogAndRegistryAgree(t *testing.T) {
	inCatalog := map[string]bool{}
	for _, m := range catalog.Methods {
		if !m.Addon() {
			continue
		}
		inCatalog[m.Name] = true
		s, ok := Lookup(m.Name)
		if !ok {
			t.Errorf("catalog method %s has no add-on spec", m.Name)
			continue
		}
		// A tool may ship for fewer architectures (Backhaul premium is
		// amd64-only); every architecture it does list must be pinned for
		// both roles with a URL or embedded bytes and a valid SHA-256.
		if len(s.Assets) == 0 {
			t.Errorf("%s: no pinned assets", m.Name)
		}
		for _, arch := range []string{"amd64", "arm64"} {
			a1, err1 := s.AssetFor("linux", arch, "iran")
			a2, err2 := s.AssetFor("linux", arch, "kharej")
			if err1 != nil && err2 != nil {
				continue
			}
			for _, a := range []Asset{a1, a2} {
				if len(a.SHA256) != 64 || (a.URL == "" && len(a.Embedded) == 0) {
					t.Errorf("%s: no pinned linux/%s asset: %+v", m.Name, arch, a)
				}
			}
		}
		if s.Topology != Reverse && s.Topology != Direct {
			t.Errorf("%s: topology %q", m.Name, s.Topology)
		}
	}
	for _, n := range Names() {
		if !inCatalog[n] {
			t.Errorf("add-on %s is registered but not in the catalog", n)
		}
	}
}

func TestFRPRender(t *testing.T) {
	s := Side{Tunnel: "web", Port: 24001, Secret: "s3cr3t", RemoteIP: "203.0.113.1", ForwardHost: "127.0.0.1",
		Forwards: []Forward{{443, 443}, {2053, 8443}}}
	s.Role = "iran"
	p, err := renderFRP(s)
	if err != nil {
		t.Fatal(err)
	}
	srv := string(p.Files["frps.toml"])
	for _, want := range []string{"bindPort = 24001", `auth.token = "s3cr3t"`, "transport.tls.force = true", "{ single = 443 }, { single = 2053 }"} {
		if !contains(srv, want) {
			t.Errorf("frps.toml lacks %q:\n%s", want, srv)
		}
	}
	s.Role = "kharej"
	p, _ = renderFRP(s)
	cli := string(p.Files["frpc.toml"])
	for _, want := range []string{`serverAddr = "203.0.113.1"`, "remotePort = 2053", "localPort = 8443", `type = "udp"`, "transport.tls.enable = true"} {
		if !contains(cli, want) {
			t.Errorf("frpc.toml lacks %q:\n%s", want, cli)
		}
	}
	if _, err := renderFRP(Side{Role: "iran"}); err == nil {
		t.Error("frp without forwards accepted")
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0) }
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
