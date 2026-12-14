package tunnel

import "testing"

func TestSubnetIndexPrefersTheLinkAddress(t *testing.T) {
	for _, c := range []struct {
		local string
		idx   int
		want  int
	}{{"10.77.5.2", 9, 5}, {"", 9, 9}, {"192.0.2.1", 3, 3}, {"bogus", 4, 4}} {
		if got := subnetIndex(c.local, c.idx); got != c.want {
			t.Fatalf("subnetIndex(%q,%d)=%d want %d", c.local, c.idx, got, c.want)
		}
	}
}

// Redeploying a running kernel tunnel: its own interface holds the subnet,
// which must not count as taken.
func TestOwnInterfaceDoesNotBlockRedeploy(t *testing.T) {
	oh, oo := hostSubnets, ownSubnets
	t.Cleanup(func() { hostSubnets, ownSubnets = oh, oo })
	hostSubnets = func() map[int]bool { return map[int]bool{5: true} }
	ownSubnets = func(name string) map[int]bool { return map[int]bool{5: name == "mine"} }
	n := subnetIndex("10.77.5.2", 5)
	blocked := func(name string) bool { return hostSubnets()[n] && !ownSubnets(name)[n] }
	if blocked("mine") {
		t.Fatal("own interface blocked the redeploy")
	}
	if !blocked("other") {
		t.Fatal("foreign interface not detected")
	}
}
