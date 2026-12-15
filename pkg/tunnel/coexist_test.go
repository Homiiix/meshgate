package tunnel

import (
	"testing"

	"meshgate/pkg/catalog"
)

// MeshGate must coexist with c-tunnel: never pick a 10.77.N subnet another
// program already uses, and never share its "ct-" interface names.
func TestNextIndexSkipsSubnetsAlreadyOnTheHost(t *testing.T) {
	orig := hostSubnets
	t.Cleanup(func() { hostSubnets = orig })
	hostSubnets = func() map[int]bool { return map[int]bool{1: true, 3: true} }
	if got := NextIndex([]catalog.TunnelConfig{{Index: 2}}); got != 4 {
		t.Fatalf("NextIndex = %d, want 4 (1 and 3 on the host, 2 in the store)", got)
	}
	if got := HostSubnetIndices(); len(got) != 2 || got[0] != 1 || got[1] != 3 {
		t.Fatalf("HostSubnetIndices = %v, want [1 3]", got)
	}
}

func TestInterfaceNamesDoNotCollideWithCTunnel(t *testing.T) {
	if d := Dev("ir-2053"); d[:3] == "ct-" {
		t.Fatalf("Dev uses c-tunnel's prefix: %s", d)
	}
}
