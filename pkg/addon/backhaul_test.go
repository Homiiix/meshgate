package addon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func TestBackhaulRenderAllTransports(t *testing.T) {
	secret := strings.Repeat("ab", 32)
	if len(backhaulVariants) != len(BackhaulMethods) {
		t.Fatalf("variants=%d methods=%d", len(backhaulVariants), len(BackhaulMethods))
	}
	for _, name := range BackhaulMethods {
		spec, ok := Lookup(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		v := backhaulVariants[name]
		s := Side{Tunnel: "web", Port: 24001, Secret: secret, RemoteIP: "203.0.113.1",
			ForwardHost: "127.0.0.1", Forwards: []Forward{{443, 443}, {2053, 8443}}, Profile: "turbo"}
		s.Role = "iran"
		p, err := spec.Render(s)
		if err != nil {
			t.Fatalf("%s iran: %v", name, err)
		}
		srv := string(p.Files["backhaul.toml"])
		for _, want := range []string{
			"[listener]", `bind_addr = "0.0.0.0:24001"`, `type = "` + v.transport + `"`,
			`token = "` + secret + `"`, "auto_tuning = false", "nodelay = true",
			`mapping = ["443=127.0.0.1:443", "2053=127.0.0.1:8443"]`,
		} {
			if !strings.Contains(srv, want) {
				t.Errorf("%s server lacks %q:\n%s", name, want, srv)
			}
		}
		if strings.Contains(srv, "remote_addr") {
			t.Errorf("%s server has client-only remote_addr:\n%s", name, srv)
		}
		if v.acceptUDP && !strings.Contains(srv, "accept_udp = true") {
			t.Errorf("%s server lacks accept_udp:\n%s", name, srv)
		}
		if !v.acceptUDP && strings.Contains(srv, "accept_udp") {
			t.Errorf("%s server has accept_udp:\n%s", name, srv)
		}
		if v.mux != strings.Contains(srv, "[mux]") {
			t.Errorf("%s mux block wrong (want %v):\n%s", name, v.mux, srv)
		}
		if v.tls {
			if _, ok := p.Files["cert.pem"]; !ok {
				t.Errorf("%s server lacks cert.pem", name)
			}
			if _, ok := p.Files["key.pem"]; !ok {
				t.Errorf("%s server lacks key.pem", name)
			}
			if !strings.Contains(srv, `tls_cert = "cert.pem"`) || !strings.Contains(srv, `tls_key = "key.pem"`) {
				t.Errorf("%s server lacks tls paths:\n%s", name, srv)
			}
		} else if _, ok := p.Files["cert.pem"]; ok {
			t.Errorf("%s unexpectedly has a certificate", name)
		}
		if v.anytls {
			if !strings.Contains(srv, `sni = "www.digikala.com"`) {
				t.Errorf("%s server lacks default AnyTLS SNI:\n%s", name, srv)
			}
			s.SNI = "cdn.example.com"
			p, _ = spec.Render(s)
			if !strings.Contains(string(p.Files["backhaul.toml"]), `sni = "cdn.example.com"`) {
				t.Errorf("%s ignored the configured SNI", name)
			}
		}

		s.Role = "kharej"
		p, err = spec.Render(s)
		if err != nil {
			t.Fatalf("%s kharej: %v", name, err)
		}
		cli := string(p.Files["backhaul.toml"])
		for _, want := range []string{
			"[dialer]", `remote_addr = "203.0.113.1:24001"`, `type = "` + v.transport + `"`,
			`token = "` + secret + `"`, "nodelay = true", "connection_pool = 8", "auto_tuning = false",
		} {
			if !strings.Contains(cli, want) {
				t.Errorf("%s client lacks %q:\n%s", name, want, cli)
			}
		}
		if strings.Contains(cli, "mapping =") || strings.Contains(cli, "[listener]") {
			t.Errorf("%s client has server-only keys:\n%s", name, cli)
		}
		if v.anytls != strings.Contains(cli, "[tls]") {
			t.Errorf("%s client tls block wrong (want %v):\n%s", name, v.anytls, cli)
		}
		if got := strings.Join(p.Args, " "); got != "-c backhaul.toml" {
			t.Errorf("%s argv = %q", name, got)
		}
	}
}

func TestBackhaulProfileTuning(t *testing.T) {
	spec, _ := Lookup("backhaul")
	s := Side{Tunnel: "t", Port: 24001, Secret: strings.Repeat("ab", 32), RemoteIP: "203.0.113.1",
		ForwardHost: "127.0.0.1", Forwards: []Forward{{443, 443}}}
	s.Role = "iran"
	for profile, want := range map[string][]string{
		"eco":   {`tuning_profile = "resource"`, `buffer_profile = "low_memory"`, "channel_size = 2048"},
		"turbo": {`tuning_profile = "balanced"`, `buffer_profile = "balanced"`, "channel_size = 4096"},
		"hyper": {`tuning_profile = "fast"`, `buffer_profile = "balanced"`, "channel_size = 4096"},
		"":      {`tuning_profile = "balanced"`, `buffer_profile = "balanced"`, "channel_size = 4096"},
	} {
		s.Profile = profile
		p, err := spec.Render(s)
		if err != nil {
			t.Fatal(err)
		}
		cfg := string(p.Files["backhaul.toml"])
		for _, w := range want {
			if !strings.Contains(cfg, w) {
				t.Errorf("profile %q: lacks %q:\n%s", profile, w, cfg)
			}
		}
	}
}

func TestBackhaulEmbeddedPatchedBinary(t *testing.T) {
	spec, _ := Lookup("backhaul")
	a, err := spec.AssetFor("linux", "amd64", "iran")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Embedded) == 0 || a.URL != "" {
		t.Fatalf("asset must be embedded with no upstream URL: url=%q embedded=%d", a.URL, len(a.Embedded))
	}
	sum := sha256.Sum256(a.Embedded)
	if hex.EncodeToString(sum[:]) != a.SHA256 {
		t.Fatalf("embedded SHA-256 = %x, pin = %s", sum, a.SHA256)
	}
	// Ensure must work without any fetcher or network URL.
	dir := t.TempDir()
	bin, err := Ensure(context.Background(), dir, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 13143728 {
		t.Fatalf("extracted binary is %d bytes, want patched premium 13143728", len(raw))
	}
	if got := sha256.Sum256(raw); hex.EncodeToString(got[:]) != "3ecdaa78a234aeb0892afbfce5bcf2ddcb7a1939f17d1c85bdc0ff91d12a11a1" {
		t.Fatalf("extracted binary sha256 = %x, want patched premium binary", got)
	}
	if _, err := spec.AssetFor("linux", "arm64", "iran"); err == nil {
		t.Error("backhaul premium is amd64-only; arm64 asset should be absent")
	}
}

func TestBackhaulProxyProtocolOption(t *testing.T) {
	spec, _ := Lookup("backhaul-wss")
	s := Side{Tunnel: "t", Port: 24001, Secret: strings.Repeat("ab", 32), RemoteIP: "203.0.113.1",
		ForwardHost: "127.0.0.1", Forwards: []Forward{{443, 443}}, RealClientIP: true}
	s.Role = "iran"
	p, err := spec.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p.Files["backhaul.toml"]), "proxy_protocol = true") {
		t.Errorf("proxy_protocol not enabled for RealClientIP:\n%s", p.Files["backhaul.toml"])
	}
	// ws has no proxy_protocol knob in Backhaul.
	ws, _ := Lookup("backhaul-ws")
	p, _ = ws.Render(s)
	if strings.Contains(string(p.Files["backhaul.toml"]), "proxy_protocol") {
		t.Errorf("ws config should not carry proxy_protocol:\n%s", p.Files["backhaul.toml"])
	}
}

func TestBackhaulRefusesBadPorts(t *testing.T) {
	for _, name := range BackhaulMethods {
		spec, _ := Lookup(name)
		base := Side{Tunnel: "t", Port: 24001, Secret: strings.Repeat("ab", 32), Role: "iran",
			RemoteIP: "203.0.113.1", ForwardHost: "127.0.0.1"}
		if _, err := spec.Render(base); err == nil {
			t.Errorf("%s accepted backhaul without forwards", name)
		}
		s := base
		s.Forwards = []Forward{{24001, 443}}
		if _, err := spec.Render(s); err == nil {
			t.Errorf("%s accepted a forwarded port equal to the tunnel port", name)
		}
	}
}
