package node

// Reviewer probes for 41ca9d7 (hub groups, node half).

import (
	"errors"
	"testing"

	"meshgate/pkg/catalog"
	"meshgate/pkg/tunnel"
)

func groupStore(t *testing.T) (*TunnelExecutor, *catalog.Store) {
	t.Helper()
	orig := tunnel.Run
	tunnel.Run = func(name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
			return "inactive", errors.New("inactive") // no unit is running in a unit test
		}
		return "active", nil
	}
	t.Cleanup(func() { tunnel.Run = orig })

	dir := t.TempDir()
	ex := &TunnelExecutor{StoreDir: dir}
	st, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"t1", "t2"} {
		tc := catalog.TunnelConfig{Name: name, Role: "iran", Method: "ws", Reverse: true,
			Index: i + 1, Port: 3081 + i, LocalIP: "198.51.100.1", RemoteIP: "203.0.113.10",
			Token: catalog.GenerateToken()}
		if err := tunnel.Create(st, &tc); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
	}
	st, err = catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return ex, st
}

// BUG (low, availability): PutGroup replaces by Removing the existing group and
// then Creating the new one. A replacement that is then rejected — a member
// that no longer exists, a port that was taken since — leaves the node with NO
// group at all, so a bad edit takes the working group down instead of being
// refused. Validate/normalize the new definition before destroying the old one.
func TestReviewPutGroupBadReplacementKeepsTheWorkingGroup(t *testing.T) {
	ex, st := groupStore(t)

	good := catalog.Group{Name: "edge", Port: 8080, Policy: "failover",
		Members: []catalog.GroupMember{{Tunnel: "t1", Target: 80, Weight: 1}}}
	if _, err := ex.PutGroup(good); err != nil {
		t.Fatalf("initial put: %v", err)
	}
	st, err := catalog.LoadStore(ex.StoreDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.FindGroup("edge"); !ok {
		t.Fatal("group was not stored")
	}

	// The owner edits the group and gets a member wrong (a tunnel that is gone).
	bad := catalog.Group{Name: "edge", Port: 8080, Policy: "failover",
		Members: []catalog.GroupMember{{Tunnel: "does-not-exist", Target: 80, Weight: 1}}}
	if _, err := ex.PutGroup(bad); err == nil {
		t.Fatal("bad replacement was accepted")
	}

	st, err = catalog.LoadStore(ex.StoreDir)
	if err != nil {
		t.Fatal(err)
	}
	g, ok := st.FindGroup("edge")
	if !ok {
		t.Fatal("a rejected group edit deleted the working group: the node now runs no group at all, while the hub still lists it")
	}
	if len(g.Members) != 1 || g.Members[0].Tunnel != "t1" {
		t.Fatalf("working group was altered by a rejected edit: %+v", g.Members)
	}
}

// Control probe: a valid replacement is applied and the member keeps a loopback
// local port in the group range.
func TestReviewPutGroupValidReplacementApplies(t *testing.T) {
	ex, _ := groupStore(t)
	g := catalog.Group{Name: "edge", Port: 8080, Policy: "failover",
		Members: []catalog.GroupMember{{Tunnel: "t1", Target: 80, Weight: 1}}}
	if _, err := ex.PutGroup(g); err != nil {
		t.Fatal(err)
	}
	g.Members = append(g.Members, catalog.GroupMember{Tunnel: "t2", Target: 81, Weight: 1})
	got, err := ex.PutGroup(g)
	if err != nil {
		t.Fatalf("valid replacement: %v", err)
	}
	if len(got.Members) != 2 {
		t.Fatalf("replacement kept %d members, want 2", len(got.Members))
	}
	for _, m := range got.Members {
		if m.Local < 30000 || m.Local > 30999 {
			t.Errorf("member %s local port %d is outside the group range", m.Tunnel, m.Local)
		}
	}
}
