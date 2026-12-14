package addon

// Reviewer probes for 33688d6..401ef94 (xray, pingtunnel, paqet, udp2raw).

import (
	"encoding/json"
	"strings"
	"testing"
)

// BUG (low): the Kharej-side freedom outbound is described as "allows only the
// target ports, then blocks", but the destination restriction is silently
// dropped when ForwardHost is a hostname — which SideFromEnv now accepts (F2,
// 6ec2084). A hostname ForwardHost therefore turns Kharej into a relay to any
// host on the allowed ports, for anyone who can reach Iran's forwarded port.
// tunnel.Normalize still requires an IP today, so this is the same "one writer
// away" class as F2 — but the renderer should refuse it or resolve it, not
// quietly widen its own allowlist.
func TestReviewXrayKharejEgressIsRestrictedToForwardHost(t *testing.T) {
	spec, ok := Lookup("xray")
	if !ok {
		t.Fatal("xray not registered")
	}
	s := Side{Tunnel: "t", Role: "kharej", Port: 7000, Secret: strings.Repeat("ab", 32),
		LocalIP: "198.51.100.2", RemoteIP: "203.0.113.1", ForwardHost: "db.internal", Dir: t.TempDir(),
		Forwards: []Forward{{443, 8080}}}
	p, err := spec.Render(s)
	if err != nil {
		return // refusing a hostname here is a fine fix
	}
	var cfg struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Settings struct {
				FinalRules []map[string]any `json:"finalRules"`
			} `json:"settings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(p.Files["config.json"], &cfg); err != nil {
		t.Fatal(err)
	}
	for _, o := range cfg.Outbounds {
		if o.Tag != "service" {
			continue
		}
		for _, r := range o.Settings.FinalRules {
			if r["action"] == "allow" {
				if _, ok := r["ip"]; !ok {
					t.Fatalf("freedom allow rule carries no destination restriction for ForwardHost %q, so Kharej reaches any host on those ports: %v", s.ForwardHost, r)
				}
				return
			}
		}
	}
	t.Fatal("the service outbound has no allow rule at all")
}

// Control probe: with an IP ForwardHost the egress rule is restricted.
func TestReviewXrayKharejEgressRestrictedWithIP(t *testing.T) {
	spec, _ := Lookup("xray")
	s := Side{Tunnel: "t", Role: "kharej", Port: 7000, Secret: strings.Repeat("ab", 32),
		LocalIP: "198.51.100.2", RemoteIP: "203.0.113.1", ForwardHost: "127.0.0.1", Dir: t.TempDir(),
		Forwards: []Forward{{443, 8080}}}
	p, err := spec.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p.Files["config.json"]), `"ip": [`) {
		t.Fatalf("no ip restriction in the rendered config:\n%s", p.Files["config.json"])
	}
	// The default outbound must be the blackhole so unmatched traffic dies.
	var cfg struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(p.Files["config.json"], &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Outbounds) == 0 || cfg.Outbounds[0].Protocol != "blackhole" {
		t.Fatalf("first (default) outbound is %+v, want blackhole", cfg.Outbounds)
	}
}

// Control probe: xray-reality must refuse to render without an SNI, and the SNI
// must reach the REALITY settings.
func TestReviewXrayRealityNeedsSNI(t *testing.T) {
	spec, _ := Lookup("xray-reality")
	s := Side{Tunnel: "t", Role: "iran", Port: 7000, Secret: strings.Repeat("ab", 32),
		LocalIP: "198.51.100.2", RemoteIP: "203.0.113.1", ForwardHost: "127.0.0.1", Dir: t.TempDir(),
		Forwards: []Forward{{443, 8080}}}
	if _, err := spec.Render(s); err == nil {
		t.Fatal("xray-reality rendered without an SNI")
	}
	s.SNI = "www.example.com"
	p, err := spec.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p.Files["config.json"]), `"serverNames": [`) {
		t.Fatalf("REALITY serverNames missing:\n%s", p.Files["config.json"])
	}
}

// Control probe: udp2raw must refuse a port range that runs past 65535 rather
// than wrapping or emitting an invalid rule.
func TestReviewUdp2rawRefusesPortOverflow(t *testing.T) {
	spec, _ := Lookup("udp2raw")
	s := Side{Tunnel: "t", Role: "iran", Port: 65535, Secret: strings.Repeat("ab", 32),
		LocalIP: "198.51.100.2", RemoteIP: "203.0.113.1", ForwardHost: "127.0.0.1",
		Forwards: []Forward{{443, 8080}, {444, 8081}}}
	if p, err := spec.Render(s); err == nil {
		t.Fatalf("udp2raw accepted a forward set that needs port 65536: raw=%v", p.RawTCP)
	}
}
