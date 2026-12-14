package tunnel

import (
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

// kernelLink builds the setup link exactly as a real deploy does: the Iran side
// normalizes its config first, so the link carries TunLocal4/TunRemote4 like
// every production link does.
func kernelLink(t *testing.T, index int) catalog.TunnelConfig {
	t.Helper()
	iran := catalog.TunnelConfig{
		Name: "ir-" + string(rune('a'+index)), Role: "iran", Method: "gre", Index: index,
		LocalIP: "198.51.100.1", RemoteIP: "203.0.113.10", Token: catalog.GenerateToken(),
	}
	if err := Normalize(&iran, nil); err != nil {
		t.Fatal(err)
	}
	link, err := catalog.EncodeSetupLink(iran)
	if err != nil {
		t.Fatal(err)
	}
	kh, err := catalog.DecodeSetupLink(link)
	if err != nil {
		t.Fatal(err)
	}
	kh.LocalIP = "203.0.113.10"
	return kh
}

func stubHostSubnets(t *testing.T, used map[int]bool) {
	t.Helper()
	origRun := Run
	Run = func(name string, args ...string) (string, error) { return "", nil }
	t.Cleanup(func() { Run = origRun })
	origSub := hostSubnets
	hostSubnets = func() map[int]bool { return used }
	t.Cleanup(func() { hostSubnets = origSub })
}

// Agreed with the coder: a kernel tunnel must NOT silently re-index on import
// (both ends share 10.77.N.1/.2, so moving one side yields a tunnel that comes
// up and carries nothing). It must refuse instead.
//
// BUG (medium): the new guard in Import only fires when the link carries no
// explicit tunnel addresses (`tc.TunLocal4 == ""`), but every link a normalized
// kernel tunnel produces DOES carry them — so the guard is dead code in the
// real hub flow and the import still lands on a subnet that is already on the
// host.
func TestReviewImportRefusesKernelSubnetAlreadyOnTheHost(t *testing.T) {
	stubHostSubnets(t, map[int]bool{5: true})
	st, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	kh := kernelLink(t, 5) // a real link: TunLocal4/TunRemote4 present
	if kh.TunLocal4 == "" {
		t.Fatal("fixture: a normalized kernel link should carry its tunnel addresses")
	}
	err = Import(st, &kh)
	if err == nil {
		t.Fatalf("import accepted a kernel tunnel on index %d although 10.77.%d.0/24 is already on this host (the link carries TunLocal4=%s): the new tunnel collides with the interface that owns it",
			kh.Index, kh.Index, kh.TunLocal4)
	}
	if !strings.Contains(err.Error(), "10.77.5.0/24") {
		t.Fatalf("error does not name the colliding subnet: %v", err)
	}
}

// L4 tunnels do not share tunnel addresses across the two ends, so they may
// still re-pick a free index on the receiving side.
func TestReviewImportRepicksL4IndexWhenHostUsesIt(t *testing.T) {
	stubHostSubnets(t, map[int]bool{5: true})
	st, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	iran := catalog.TunnelConfig{
		Name: "ir-3085", Role: "iran", Method: "ws", Reverse: true, Index: 5, Port: 3085,
		LocalIP: "198.51.100.1", RemoteIP: "203.0.113.10", Token: catalog.GenerateToken(),
	}
	link, err := catalog.EncodeSetupLink(iran)
	if err != nil {
		t.Fatal(err)
	}
	kh, err := catalog.DecodeSetupLink(link)
	if err != nil {
		t.Fatal(err)
	}
	kh.LocalIP = "203.0.113.10"
	if err := Import(st, &kh); err != nil {
		t.Fatalf("import of an L4 tunnel: %v", err)
	}
	if kh.Index == 5 {
		t.Fatal("L4 import kept index 5 although 10.77.5.0/24 is already on this host")
	}
}

// Control probe: when the index is free in the store AND on the host, import
// keeps the sender's index (the common case, no renaming side effects).
func TestReviewImportKeepsIndexWhenNothingCollides(t *testing.T) {
	stubHostSubnets(t, map[int]bool{5: true})
	st, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	kh := kernelLink(t, 7)
	if err := Import(st, &kh); err != nil {
		t.Fatalf("import: %v", err)
	}
	if kh.Index != 7 {
		t.Fatalf("import moved a free index: got %d, want 7", kh.Index)
	}
}
