package tunnel

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

func pinned(name, method, local, remote string, ports ...string) catalog.TunnelConfig {
	return catalog.TunnelConfig{Name: name, Role: "iran", Method: method, LocalIP: local, RemoteIP: remote, PinIPs: true, Ports: ports}
}

func TestPinnedTunnelUsesItsAddressesInTheEngine(t *testing.T) {
	tc := pinned("a", "tcp", "192.0.2.1", "198.51.100.1", "443")
	if err := Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
	env := Env(tc)
	for _, want := range []string{`MULTIPATH="1"`, `LOCAL_IP="192.0.2.1"`, `REMOTE_IP="198.51.100.1"`, `FORWARD_HOST="192.0.2.1"`} {
		if !strings.Contains(env, want+"\n") {
			t.Errorf("env lacks %s:\n%s", want, env)
		}
	}
	tc.PinIPs = false
	if env = Env(tc); strings.Contains(env, "MULTIPATH") || !strings.Contains(env, `FORWARD_HOST=""`) {
		t.Errorf("an ordinary tunnel changed:\n%s", env)
	}
}

func TestPinnedGroupMemberStaysOnLoopback(t *testing.T) {
	tc := pinned("a", "tcp", "192.0.2.1", "198.51.100.1", "30000=443")
	tc.ForwardHost = "127.0.0.1"
	if err := Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
	if env := Env(tc); !strings.Contains(env, `FORWARD_HOST="127.0.0.1"`) {
		t.Errorf("the group's own port is no longer the only entry:\n%s", env)
	}
}

func TestSamePortOnTwoIranAddresses(t *testing.T) {
	other := func(change func(*catalog.TunnelConfig)) []catalog.TunnelConfig {
		o := pinned("a", "tcp", "192.0.2.1", "198.51.100.1", "443")
		if change != nil {
			change(&o)
		}
		if err := Normalize(&o, nil); err != nil {
			t.Fatal(err)
		}
		return []catalog.TunnelConfig{o}
	}
	b := pinned("b", "gre", "192.0.2.2", "198.51.100.1", "443")
	if err := Normalize(&b, other(nil)); err != nil {
		t.Errorf("443 on another address was refused: %v", err)
	}
	same := pinned("b", "gre", "192.0.2.1", "198.51.100.2", "443")
	if err := Normalize(&same, other(nil)); err == nil || !strings.Contains(err.Error(), "already forwarded by tunnel") {
		t.Errorf("443 twice on one address: %v", err)
	}
	// A tunnel that is not pinned takes the port on every address.
	b = pinned("b", "gre", "192.0.2.2", "198.51.100.1", "443")
	if err := Normalize(&b, other(func(o *catalog.TunnelConfig) { o.PinIPs = false })); err == nil {
		t.Error("443 was accepted next to a tunnel that holds it on every address")
	}
}

func TestPinRefusals(t *testing.T) {
	for _, m := range catalog.Methods {
		if m.Legacy || catalog.PinsIPs(m.Name) {
			continue
		}
		local, remote := "192.0.2.1", "198.51.100.1"
		if m.IPv6Underlay {
			local, remote = "2001:db8::1", "2001:db8::2"
		}
		tc := pinned("a", m.Name, local, remote, "443")
		if err := Normalize(&tc, nil); err == nil || !strings.Contains(err.Error(), "cannot be kept to chosen IPs") {
			t.Errorf("%s: %v", m.Name, err)
		}
	}
	tc := pinned("a", "gre", "192.0.2.1", "198.51.100.1")
	tc.BackupMethod = "wireguard"
	if err := Normalize(&tc, nil); err == nil || !strings.Contains(err.Error(), "wireguard") {
		t.Errorf("a backup that leaves the chosen IPs was accepted: %v", err)
	}
	tc = pinned("a", "tcp", "", "198.51.100.1")
	if err := Normalize(&tc, nil); err == nil {
		t.Error("a pinned tunnel without a local address was accepted")
	}
	tc = pinned("a", "tcp", "192.0.2.1", "0.0.0.0")
	if err := Normalize(&tc, nil); err == nil {
		t.Error("a pinned tunnel without a peer address was accepted")
	}
}

func TestPinnedLinkIsRefusedByOlderVersions(t *testing.T) {
	tc := pinned("a", "tcp", "192.0.2.1", "198.51.100.1", "443")
	tc.StreamTLS = true
	if err := Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
	link, err := catalog.EncodeSetupLink(tc)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "ctunnel://"))
	var old catalog.TunnelConfig // what an older version reads
	if err := json.Unmarshal(raw, &old); err != nil || old.Name != "" || old.Method != "" {
		t.Errorf("an older version would import it and ignore the addresses: %+v %v", old, err)
	}
	got, err := catalog.DecodeSetupLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if !got.PinIPs || got.LocalIP != "198.51.100.1" || got.RemoteIP != "192.0.2.1" || got.Role != "kharej" {
		t.Errorf("peer config: %+v", got)
	}
	// The flag without its envelope.
	got.PinIPs = true
	bare, _ := json.Marshal(got)
	if _, err := catalog.DecodeSetupLink("ctunnel://" + base64.RawURLEncoding.EncodeToString(bare)); err == nil {
		t.Error("a pinned link without its envelope was accepted")
	}
}

func TestWildcardForwardHostHoldsEveryAddress(t *testing.T) {
	for _, host := range []string{"0.0.0.0", "::"} {
		o := catalog.TunnelConfig{Name: "a", Role: "iran", Method: "tcp", LocalIP: "192.0.2.1", RemoteIP: "198.51.100.1", Ports: []string{"443"}, ForwardHost: host}
		if err := Normalize(&o, nil); err != nil {
			t.Fatal(err)
		}
		b := pinned("b", "tcp", "192.0.2.2", "198.51.100.1", "443")
		if err := Normalize(&b, []catalog.TunnelConfig{o}); err == nil {
			t.Errorf("443 on one address was accepted next to %s:443", host)
		}
	}
}

// Users connect to one IP of the Iran server, the tunnel runs over another.
func TestPortsOnTheirOwnIP(t *testing.T) {
	for _, tc := range []catalog.TunnelConfig{
		pinned("a", "tcp", "192.0.2.1", "198.51.100.1", "443"),
		{Name: "a", Role: "iran", Method: "wireguard", LocalIP: "192.0.2.1", RemoteIP: "198.51.100.1", Ports: []string{"443"}}, // any method that is not an add-on
	} {
		tc.PortIP = "192.0.2.2"
		if err := Normalize(&tc, nil); err != nil {
			t.Fatal(err)
		}
		if env := Env(tc); !strings.Contains(env, `FORWARD_HOST="192.0.2.2"`) || !strings.Contains(env, `LOCAL_IP="192.0.2.1"`) {
			t.Errorf("%s:\n%s", tc.Method, env)
		}
		b := pinned("b", "gre", "192.0.2.1", "198.51.100.2", "443")
		if err := Normalize(&b, []catalog.TunnelConfig{tc}); err != nil {
			t.Errorf("443 on the other IP was refused: %v", err)
		}
		c := pinned("c", "gre", "192.0.2.2", "198.51.100.2", "443")
		if err := Normalize(&c, []catalog.TunnelConfig{tc}); err == nil {
			t.Error("443 was accepted twice on 192.0.2.2")
		}
		tc.ForwardHost = "127.0.0.1" // a group member stays inside
		if tc.ForwardBind() != "127.0.0.1" {
			t.Errorf("group member offers its port on %s", tc.ForwardBind())
		}
		if k := catalog.PeerConfig(tc); k.PortIP != "" {
			t.Errorf("the Kharej side got an IP of the Iran server: %s", k.PortIP)
		}
	}
	for _, bad := range []catalog.TunnelConfig{{Method: "backpack", PortIP: "192.0.2.2"}, {Method: "tcp", PortIP: "second"}, {Method: "tcp", PortIP: "0.0.0.0"}} {
		bad.Name, bad.Role, bad.LocalIP, bad.RemoteIP, bad.Ports = "x", "iran", "192.0.2.1", "198.51.100.1", []string{"443"}
		if err := Normalize(&bad, nil); err == nil {
			t.Errorf("%s with ports on %s was accepted", bad.Method, bad.PortIP)
		}
	}
}
