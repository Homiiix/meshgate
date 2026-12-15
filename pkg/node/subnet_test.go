package node

import (
	"sort"
	"testing"

	"meshgate/pkg/catalog"
)

func TestTunnelExecutorUsedSubnetsIncludesAllStoreTunnels(t *testing.T) {
	dir := t.TempDir()
	st, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Tunnels = append(st.Tunnels,
		catalog.TunnelConfig{Name: "a", Index: 4},
		catalog.TunnelConfig{Name: "b", Index: 2},
		catalog.TunnelConfig{Name: "zero", Index: 0},
	)
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	used, err := (&TunnelExecutor{StoreDir: dir}).UsedSubnets()
	if err != nil {
		t.Fatal(err)
	}
	if !sort.IntsAreSorted(used) {
		t.Fatalf("UsedSubnets not sorted: %v", used)
	}
	has := map[int]bool{}
	for _, n := range used {
		has[n] = true
	}
	if !has[2] || !has[4] || has[0] {
		t.Fatalf("UsedSubnets = %v, want store indexes 2 and 4", used)
	}
}
