package catalog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func l4Tunnel(name string, port int, forwards ...string) TunnelConfig {
	return TunnelConfig{
		Name: name, Role: "iran", Method: "tcp", Index: 1,
		LocalIP: "192.0.2.10", RemoteIP: "198.51.100.20",
		Port: port, Ports: forwards,
	}
}

func TestNormalizeGroupAllocatesLoopbackPorts(t *testing.T) {
	tunnels := []TunnelConfig{l4Tunnel("a", 3100), l4Tunnel("b", 3101)}
	g := Group{
		Name: "web", Port: 443, Policy: "failover",
		Members: []GroupMember{{Tunnel: "a", Target: 8443}, {Tunnel: "b", Target: 8443}},
	}
	if err := NormalizeGroup(&g, tunnels, nil); err != nil {
		t.Fatal(err)
	}
	if g.Members[0].Local == 0 || g.Members[1].Local == 0 {
		t.Fatalf("local ports not allocated: %+v", g.Members)
	}
	if g.Members[0].Local == g.Members[1].Local {
		t.Fatalf("members share a local port: %d", g.Members[0].Local)
	}
	if g.Members[0].Weight != 1 {
		t.Fatalf("weight = %d, want default 1", g.Members[0].Weight)
	}
	if g.Members[0].Local < 30000 || g.Members[0].Local > 30999 {
		t.Fatalf("local port %d outside the reserved range", g.Members[0].Local)
	}
}

// TestGroupPortCannotStealATunnelPort is the collision that produces a listener
// that silently fails to bind.
func TestGroupPortCannotStealATunnelPort(t *testing.T) {
	// A tunnel that is NOT a member still owns its forwarded port.
	unrelated := l4Tunnel("other", 3105, "443=9443")
	tunnels := []TunnelConfig{l4Tunnel("a", 3100, "443=8443"), unrelated}
	g := Group{Name: "web", Port: 443, Members: []GroupMember{{Tunnel: "a", Target: 8443, Local: 30001}}}
	if err := NormalizeGroup(&g, tunnels, nil); err == nil {
		t.Fatal("group took a port forwarded by an unrelated tunnel")
	}

	// A member's own forward is about to be rewritten, so it must not block the
	// group: this is the normal conversion path.
	only := Group{Name: "web2", Port: 443, Members: []GroupMember{{Tunnel: "a", Target: 8443, Local: 30001}}}
	if err := NormalizeGroup(&only, []TunnelConfig{l4Tunnel("a", 3100, "443=8443")}, nil); err != nil {
		t.Fatalf("converting an existing tunnel into a member was refused: %v", err)
	}
	// A group port that collides with another group is refused too.
	other := Group{Name: "other", Port: 8443, Members: []GroupMember{{Tunnel: "a", Target: 1, Local: 30009}}}
	g2 := Group{Name: "web2", Port: 8443, Members: []GroupMember{{Tunnel: "a", Target: 8443, Local: 30001}}}
	if err := NormalizeGroup(&g2, tunnels, []Group{other}); err == nil {
		t.Fatal("two groups claim the same public port")
	}
}

func TestGroupRejectsBadMembers(t *testing.T) {
	kernel := TunnelConfig{Name: "k", Role: "iran", Method: "gre", Index: 2,
		LocalIP: "192.0.2.10", RemoteIP: "198.51.100.20"}
	addon := l4Tunnel("rh", 3200)
	addon.Method = "rathole"
	tunnels := []TunnelConfig{l4Tunnel("a", 3100), kernel, addon}

	cases := map[string]Group{
		"add-on member":  {Name: "g", Port: 443, Members: []GroupMember{{Tunnel: "rh", Target: 80}}},
		"unknown tunnel": {Name: "g", Port: 443, Members: []GroupMember{{Tunnel: "nope", Target: 80}}},
		"kernel method":  {Name: "g", Port: 443, Members: []GroupMember{{Tunnel: "k", Target: 80}}},
		"no target":      {Name: "g", Port: 443, Members: []GroupMember{{Tunnel: "a"}}},
		"duplicate":      {Name: "g", Port: 443, Members: []GroupMember{{Tunnel: "a", Target: 80}, {Tunnel: "a", Target: 81}}},
		"no members":     {Name: "g", Port: 443},
		"no port":        {Name: "g", Members: []GroupMember{{Tunnel: "a", Target: 80}}},
		"bad name":       {Name: "Bad Name", Port: 443, Members: []GroupMember{{Tunnel: "a", Target: 80}}},
		"bad weight":     {Name: "g", Port: 443, Members: []GroupMember{{Tunnel: "a", Target: 80, Weight: -1}}},
	}
	for label, g := range cases {
		if err := NormalizeGroup(&g, tunnels, nil); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
}

func TestGroupPolicyNormalization(t *testing.T) {
	for in, want := range map[string]string{
		"": "failover", "FAILOVER": "failover", "active-passive": "failover",
		"balance": "balance", "rr": "balance", "sticky": "sticky", "affinity": "sticky",
	} {
		got, ok := NormalizeGroupPolicy(in)
		if !ok || got != want {
			t.Fatalf("NormalizeGroupPolicy(%q) = %q,%v want %q", in, got, ok, want)
		}
	}
	if _, ok := NormalizeGroupPolicy("random"); ok {
		t.Fatal("accepted an unknown policy")
	}
	g := Group{Name: "g", Port: 443, Policy: "nonsense", Members: []GroupMember{{Tunnel: "a", Target: 80}}}
	if err := NormalizeGroup(&g, []TunnelConfig{l4Tunnel("a", 3100)}, nil); err == nil {
		t.Fatal("accepted an unknown policy on a group")
	}
}

// TestMemberTunnelMakesTheMemberLoopbackOnly is what keeps users from bypassing
// the group by hitting the member's own port.
func TestMemberTunnelMakesTheMemberLoopbackOnly(t *testing.T) {
	g := Group{Name: "web", Port: 443, Members: []GroupMember{{Tunnel: "a", Target: 8443, Local: 30001}}}
	tc := l4Tunnel("a", 3100, "443=8443")
	out := g.MemberTunnel(tc, g.Members[0])
	if out.ForwardHost != "127.0.0.1" {
		t.Fatalf("ForwardHost = %q, want 127.0.0.1", out.ForwardHost)
	}
	if len(out.Ports) != 1 || out.Ports[0] != "30001=8443" {
		t.Fatalf("ports = %v, want [30001=8443]", out.Ports)
	}
	// The original is untouched, so callers can keep using it.
	if tc.ForwardHost != "" || len(tc.Ports) != 1 || tc.Ports[0] != "443=8443" {
		t.Fatalf("MemberTunnel mutated its input: %+v", tc)
	}
}

func TestGroupForTunnel(t *testing.T) {
	groups := []Group{{Name: "web", Members: []GroupMember{{Tunnel: "a"}, {Tunnel: "b"}}}}
	if g, ok := GroupForTunnel("b", groups); !ok || g.Name != "web" {
		t.Fatalf("GroupForTunnel(b) = %+v,%v", g, ok)
	}
	if _, ok := GroupForTunnel("z", groups); ok {
		t.Fatal("found a group for an unrelated tunnel")
	}
}

func TestGroupStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := Group{Name: "web", Port: 443, Policy: "balance",
		Members: []GroupMember{{Tunnel: "a", Target: 8443, Local: 30001, Weight: 2}}}
	if err := st.UpsertGroup(g); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reloaded.FindGroup("web")
	if !ok {
		t.Fatal("group did not survive a reload")
	}
	if got.Port != 443 || got.Policy != "balance" || len(got.Members) != 1 || got.Members[0].Weight != 2 {
		t.Fatalf("reloaded group = %+v", got)
	}
	if err := reloaded.DeleteGroup("web"); err != nil {
		t.Fatal(err)
	}
	again, _ := LoadStore(filepath.Join(dir))
	if _, ok := again.FindGroup("web"); ok {
		t.Fatal("group survived deletion")
	}
}

// TestGroupPressureOlderStateFiles checks a state.json written before groups
// existed still loads.
func TestGroupPressureOlderStateFiles(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"tunnels":[{"name":"a","role":"iran","method":"tcp","local_ip":"192.0.2.1","remote_ip":"198.51.100.1","port":3100,"token":"` + strings.Repeat("ab", 32) + `"}]}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LoadStore(dir)
	if err != nil {
		t.Fatalf("legacy state rejected: %v", err)
	}
	if len(st.Tunnels) != 1 || len(st.Groups) != 0 {
		t.Fatalf("legacy load = %d tunnels, %d groups", len(st.Tunnels), len(st.Groups))
	}
}
