package tunnel

import (
	"testing"

	"meshgate/pkg/catalog"
)

// BUG (medium, coexistence with c-tunnel): NextIndex now skips 10.77.N subnets
// that already exist on the host, but Import only calls NextIndex when the
// incoming index collides with a tunnel in MeshGate's own store. A link whose
// index is free in the store but already owned on this host — a c-tunnel
// interface, or anything else on 10.77.5.0/24 — is adopted as-is, so the
// Kharej side still lands on a subnet that is already in use.
func TestReviewImportSkipsSubnetAlreadyOnTheHost(t *testing.T) {
	origRun := Run
	Run = func(name string, args ...string) (string, error) { return "", nil }
	t.Cleanup(func() { Run = origRun })
	origSub := hostSubnets
	hostSubnets = func() map[int]bool { return map[int]bool{5: true} }
	t.Cleanup(func() { hostSubnets = origSub })

	st, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Iran built a kernel tunnel on index 5. This host already has
	// 10.77.5.0/24 on a c-tunnel interface that MeshGate's store knows nothing
	// about.
	iran := catalog.TunnelConfig{
		Name: "ir-5", Role: "iran", Method: "gre", Index: 5,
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
		t.Fatalf("import: %v", err)
	}
	if kh.Index == 5 {
		t.Fatalf("kharej kept index %d although 10.77.%d.0/24 is already on this host: the new tunnel collides with the interface that owns it", kh.Index, kh.Index)
	}
}

// Control probe: when the index is free in the store AND on the host, import
// keeps the sender's index (the common case, no renaming side effects).
func TestReviewImportKeepsIndexWhenNothingCollides(t *testing.T) {
	origRun := Run
	Run = func(name string, args ...string) (string, error) { return "", nil }
	t.Cleanup(func() { Run = origRun })
	origSub := hostSubnets
	hostSubnets = func() map[int]bool { return map[int]bool{5: true} }
	t.Cleanup(func() { hostSubnets = origSub })

	st, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	iran := catalog.TunnelConfig{
		Name: "ir-7", Role: "iran", Method: "gre", Index: 7,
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
		t.Fatalf("import: %v", err)
	}
	if kh.Index != 7 {
		t.Fatalf("import moved a free index: got %d, want 7", kh.Index)
	}
}
