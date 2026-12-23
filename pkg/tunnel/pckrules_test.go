package tunnel

import (
	"errors"
	"slices"
	"testing"

	"meshgate/pkg/catalog"
)

// An engine that was killed cannot remove its firewall rules, and after the
// removal nothing else would: only the tunnel's secret identifies them.
func TestRemoveClearsRulesOfAKilledPCKEngine(t *testing.T) {
	origRun, origClean := Run, cleanPCKRules
	t.Cleanup(func() { Run, cleanPCKRules = origRun, origClean })
	Run = func(_ string, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "is-active" {
			return "inactive", errors.New("exit status 3")
		}
		return "", nil
	}
	for _, c := range []struct {
		method, backup string
		want           bool
	}{{"pck", "", true}, {"faketcp", "", true}, {"tcp", "pck", true}, {"tcp", "", false}, {"gre", "", false}} {
		var cleaned []string
		cleanPCKRules = func(tokens ...string) { cleaned = append(cleaned, tokens...) }
		st, err := catalog.LoadStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		tc := catalog.TunnelConfig{Name: "t", Role: "iran", Method: c.method, BackupMethod: c.backup, LocalIP: "192.0.2.1", RemoteIP: "192.0.2.2", MTU: 1400}
		if err := Save(st, &tc); err != nil {
			t.Fatalf("%s: %v", c.method, err)
		}
		if err := Remove(st, "t"); err != nil {
			t.Fatalf("%s: %v", c.method, err)
		}
		var want []string
		if c.want {
			want = []string{tc.Token}
		}
		if tc.Token == "" || !slices.Equal(cleaned, want) {
			t.Errorf("%s with backup %q: cleaned %q, want %q", c.method, c.backup, cleaned, want)
		}
	}
}
