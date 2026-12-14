package tunnel

import (
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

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

// Import itself, with the host's subnet owners stubbed: the tunnel's own
// interface alone does not block (redeploy); a foreign interface does, even
// when the own interface also carries the subnet.
func TestImportSubnetGuardOwnVersusForeignInterfaces(t *testing.T) {
	for _, c := range []struct {
		owners  func(own string) []string
		refused bool
	}{
		{func(own string) []string { return []string{own} }, false},
		{func(own string) []string {
			return []string{own, own + "-r", own + ".7", own + "-x", own + "-x.2", own + "-6"}
		}, false},
		{func(own string) []string { return []string{own, "eth1"} }, true},
		{func(own string) []string { return []string{own + "-z"} }, true},
		{func(own string) []string { return []string{own + ".x"} }, true},
		{func(own string) []string { return []string{own + ".0"} }, true},
		{func(own string) []string { return []string{own + "-x.01"} }, true},
		{func(own string) []string { return []string{own + ".17"} }, true},
		{func(string) []string { return []string{"ct-old"} }, true},
	} {
		kh := kernelLink(t, 5)
		// Import names the Kharej side's tunnel; its own interface uses that name.
		owners := c.owners(Dev(SanitizeName(MirrorName(kh.Name, kh.Role))))
		stubHostSubnets(t, map[int]bool{5: true})
		orig := subnetOwners
		subnetOwners = func() map[int][]string { return map[int][]string{5: owners} }
		st, err := catalog.LoadStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		err = Import(st, &kh)
		subnetOwners = orig
		refused := err != nil && strings.Contains(err.Error(), "already used on this server")
		if refused != c.refused || (!c.refused && err != nil) {
			t.Fatalf("owners %v: err=%v, want refused=%v (and success when not refused)", owners, err, c.refused)
		}
	}
}
