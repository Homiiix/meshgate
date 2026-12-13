package tunnel

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/group"
)

func groupTunnel(name string, port, index int) catalog.TunnelConfig {
	return catalog.TunnelConfig{
		Name: name, Role: "iran", Method: "tcp", Index: index,
		LocalIP: "192.0.2.10", RemoteIP: "198.51.100.20",
		Port: port, Ports: []string{"443=8443"},
		Token: strings.Repeat("ab", 32),
	}
}

func TestBuildGroupConfigMapsMembersToLoopback(t *testing.T) {
	g := catalog.Group{
		Name: "web", Port: 443, Policy: "balance", ProxyProtocol: true,
		Members: []catalog.GroupMember{
			{Tunnel: "a", Target: 8443, Local: 30001, Weight: 3},
			{Tunnel: "b", Target: 8443, Local: 30002},
		},
	}
	cfg, err := BuildGroupConfig(g)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":443" {
		t.Fatalf("listen = %q", cfg.Listen)
	}
	if cfg.Policy != group.PolicyBalance {
		t.Fatalf("policy = %q", cfg.Policy)
	}
	if !cfg.SendProxyProtocol {
		t.Fatal("proxy protocol flag lost")
	}
	if len(cfg.Members) != 2 {
		t.Fatalf("members = %d", len(cfg.Members))
	}
	if cfg.Members[0].Addr != "127.0.0.1:30001" || cfg.Members[0].Weight != 3 {
		t.Fatalf("member 0 = %+v", cfg.Members[0])
	}
	if cfg.Members[1].Weight != 0 {
		// Weight 0 is passed through and normalised to 1 by the balancer.
		t.Fatalf("member 1 weight = %d, want 0 passed through", cfg.Members[1].Weight)
	}
	if cfg.ProbeEvery != DefaultGroupProbeEvery {
		t.Fatalf("probe every = %v", cfg.ProbeEvery)
	}
}

func TestBuildGroupConfigProbeSettings(t *testing.T) {
	base := catalog.Group{Name: "g", Port: 443, Members: []catalog.GroupMember{{Tunnel: "a", Target: 1, Local: 30001}}}

	off := base
	off.ProbeSeconds = -1
	cfg, err := BuildGroupConfig(off)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProbeEvery != 0 {
		t.Fatalf("negative probe disabled should mean no probing, got %v", cfg.ProbeEvery)
	}

	custom := base
	custom.ProbeSeconds = 30
	custom.IdleSeconds = 45
	cfg, err = BuildGroupConfig(custom)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProbeEvery != 30*time.Second || cfg.IdleTimeout != 45*time.Second {
		t.Fatalf("probe/idle = %v/%v", cfg.ProbeEvery, cfg.IdleTimeout)
	}
}

func TestBuildGroupConfigRejectsIncompleteMember(t *testing.T) {
	g := catalog.Group{Name: "g", Port: 443, Members: []catalog.GroupMember{{Tunnel: "a", Target: 80, Local: 0}}}
	if _, err := BuildGroupConfig(g); err == nil {
		t.Fatal("accepted a member with no local port")
	}
	g.Policy = "nonsense"
	g.Members[0].Local = 30001
	if _, err := BuildGroupConfig(g); err == nil {
		t.Fatal("accepted an unknown policy")
	}
}

// TestLinkProbeUsesTunnelState pins that a member with no live peer is reported
// down even when nothing has been dialled yet.
func TestLinkProbeUsesTunnelState(t *testing.T) {
	g := catalog.Group{Name: "g", Port: 443, Members: []catalog.GroupMember{{Tunnel: "a", Target: 80, Local: 30001}}}
	cfg, err := BuildGroupConfig(g)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LinkProbe == nil {
		t.Fatal("LinkProbe not wired")
	}
	up, detail := cfg.LinkProbe("a")
	if up {
		t.Fatal("reported a member up with no live link")
	}
	if detail == "" {
		t.Fatal("no explanation for the down state")
	}
}

func TestCreateGroupRewritesMemberTunnels(t *testing.T) {
	dir := t.TempDir()
	st, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := groupTunnel("a", 3100, 1)
	b := groupTunnel("b", 3101, 2)
	if err := st.Upsert(a); err != nil {
		t.Fatal(err)
	}
	if err := st.Upsert(b); err != nil {
		t.Fatal(err)
	}

	var applied []string
	g := catalog.Group{Name: "web", Port: 443, Policy: "failover",
		Members: []catalog.GroupMember{{Tunnel: "a", Target: 8443}, {Tunnel: "b", Target: 8443}}}
	if err := createGroupWith(st, &g, func(tc catalog.TunnelConfig) error {
		applied = append(applied, tc.Name)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(applied) != 2 {
		t.Fatalf("applied %v, want both members restarted", applied)
	}

	saved, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range g.Members {
		tc, ok := saved.Find(m.Tunnel)
		if !ok {
			t.Fatalf("member %q missing", m.Tunnel)
		}
		if tc.ForwardHost != "127.0.0.1" {
			t.Fatalf("member %q ForwardHost = %q", m.Tunnel, tc.ForwardHost)
		}
		if len(tc.Ports) != 1 {
			t.Fatalf("member %q ports = %v", m.Tunnel, tc.Ports)
		}
		if !strings.HasSuffix(tc.Ports[0], "=8443") {
			t.Fatalf("member %q port = %q, want <local>=8443", m.Tunnel, tc.Ports[0])
		}
	}
	stored, ok := saved.FindGroup("web")
	if !ok || len(stored.Members) != 2 || stored.Members[0].Local == 0 {
		t.Fatalf("group not stored with allocated ports: %+v", stored)
	}
}

func TestRemoveGroupRestoresMembers(t *testing.T) {
	dir := t.TempDir()
	st, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Upsert(groupTunnel("a", 3100, 1)); err != nil {
		t.Fatal(err)
	}
	g := catalog.Group{Name: "web", Port: 443,
		Members: []catalog.GroupMember{{Tunnel: "a", Target: 8443}}}
	if err := createGroupWith(st, &g, nil); err != nil {
		t.Fatal(err)
	}
	if err := removeGroupWith(st, "web", nil); err != nil {
		t.Fatal(err)
	}
	saved, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := saved.FindGroup("web"); ok {
		t.Fatal("group still present")
	}
	tc, _ := saved.Find("a")
	if tc.ForwardHost != "" {
		t.Fatalf("member still bound to loopback: %q", tc.ForwardHost)
	}
	if len(tc.Ports) != 1 || !strings.HasSuffix(tc.Ports[0], "=8443") {
		t.Fatalf("member ports not restored: %v", tc.Ports)
	}
}

func TestGroupStatusRoundTrip(t *testing.T) {
	GroupRunDir = t.TempDir()
	defer func() { GroupRunDir = "/run/meshgate" }()

	if got := ReadAllGroupStatus(); len(got) != 0 {
		t.Fatalf("expected no status, got %d", len(got))
	}
	st := GroupStatus{Name: "web", Port: 443, Policy: "failover", Healthy: 1, At: time.Now()}
	if err := writeGroupStatus(st); err != nil {
		t.Fatal(err)
	}
	read, err := ReadGroupStatus("web")
	if err != nil {
		t.Fatal(err)
	}
	if read.Port != 443 || read.Policy != "failover" || read.Healthy != 1 {
		t.Fatalf("read back %+v", read)
	}
	all := ReadAllGroupStatus()
	if len(all) != 1 || all[0].Name != "web" {
		t.Fatalf("ReadAllGroupStatus = %+v", all)
	}
}

func TestGroupSupervisorStartsAndStops(t *testing.T) {
	GroupRunDir = t.TempDir()
	defer func() { GroupRunDir = "/run/meshgate" }()

	// Reserve an ephemeral port, then release it so the group can bind it.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	dir := t.TempDir()
	st, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Upsert(groupTunnel("a", 3100, 1)); err != nil {
		t.Fatal(err)
	}
	g := catalog.Group{Name: "web", Port: port, Policy: "failover",
		Members: []catalog.GroupMember{{Tunnel: "a", Target: 8443}}}
	if err := catalog.NormalizeGroup(&g, st.Tunnels, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertGroup(g); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sup := NewGroupSupervisor(ctx, dir)
	if err := sup.Reload(); err != nil {
		t.Fatal(err)
	}
	sup.Publish()

	// The listener must be bound: connecting to it has to succeed even though
	// the member has no live peer to steer to.
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("group port not bound: %v", err)
	}
	_ = c.Close()

	published, err := ReadGroupStatus("web")
	if err != nil {
		t.Fatalf("status not published: %v", err)
	}
	if published.Port != port || published.Healthy != 0 {
		t.Fatalf("published %+v, want port %d and no healthy member", published, port)
	}

	sup.CloseAll()
	if _, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond); err == nil {
		t.Fatal("port still accepting after CloseAll")
	}
}
