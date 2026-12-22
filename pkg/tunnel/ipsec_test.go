package tunnel

import (
	"slices"
	"testing"
	"time"

	"meshgate/pkg/catalog"
)

func TestLosesIPsec(t *testing.T) {
	tc := func(name, method, backup, remote string, more ...string) catalog.TunnelConfig {
		return catalog.TunnelConfig{Name: name, Method: method, BackupMethod: backup, RemoteIP: remote, RemoteAlternates: more}
	}
	vti := tc("t", "vti", "", "192.0.2.2")
	for name, c := range map[string]struct {
		remove, other catalog.TunnelConfig
		want          bool
	}{
		"primary":           {vti, tc("o", "xfrm-ipsec", "", "192.0.2.2"), true},
		"backup":            {vti, tc("o", "gre", "xfrm-ipsec", "192.0.2.2"), true},
		"alternate address": {vti, tc("o", "xfrm-ipsec", "", "192.0.2.9", "192.0.2.2"), true},
		"unknown address":   {vti, tc("o", "xfrm-ipsec", "", ""), true},
		"another xfrm":      {tc("t", "xfrm-ipsec", "", "192.0.2.2"), tc("o", "xfrm-ipsec", "", "192.0.2.2"), true},
		"removed backup":    {tc("t", "gre", "vti", "192.0.2.2"), tc("o", "xfrm-ipsec", "", "192.0.2.2"), true},
		"another server":    {vti, tc("o", "xfrm-ipsec", "", "192.0.2.9"), false},
		"no encryption":     {vti, tc("o", "gre", "", "192.0.2.2"), false},
		"harmless removal":  {tc("t", "gre", "", "192.0.2.2"), tc("o", "xfrm-ipsec", "", "192.0.2.2"), false},
		"itself":            {tc("t", "xfrm-ipsec", "", "192.0.2.2"), tc("t", "xfrm-ipsec", "", "192.0.2.2"), false},
	} {
		if got := LosesIPsec(c.remove, []catalog.TunnelConfig{c.remove, c.other}); (got != "") != c.want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Another process cannot add an IPsec tunnel between the check and the removal.
func TestSaveOfIPsecWaitsForARemoval(t *testing.T) {
	orig := Run
	Run = func(name string, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "is-active" {
			return "inactive", errBusy
		}
		return "", nil
	}
	t.Cleanup(func() { Run = orig })
	dir := t.TempDir()
	add := func(name, method string) error {
		s, err := catalog.LoadStore(dir)
		if err != nil {
			return err
		}
		return Save(s, &catalog.TunnelConfig{Name: name, Role: "iran", Method: method, LocalIP: "192.0.2.1", RemoteIP: "192.0.2.2", MTU: 1400})
	}
	if err := add("t", "vti"); err != nil {
		t.Fatal(err)
	}
	saved := make(chan error, 1)
	err := RemoveIf(dir, "t", func(*catalog.Store, catalog.TunnelConfig) error {
		go func() { saved <- add("office", "xfrm-ipsec") }()
		select {
		case err := <-saved:
			t.Errorf("saved during the removal: %v", err)
		case <-time.After(300 * time.Millisecond):
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	if st, err := catalog.LoadStore(dir); err != nil || !slices.ContainsFunc(st.Tunnels, func(tc catalog.TunnelConfig) bool { return tc.Name == "office" }) {
		t.Fatalf("office was not saved: %v", err)
	}
}

// Taking a tunnel down takes seconds. What the panel saves meanwhile stays.
func TestRemovalKeepsATunnelSavedMeanwhile(t *testing.T) {
	orig := Run
	Run = func(_ string, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "is-active" {
			return "inactive", errBusy
		}
		return "", nil
	}
	t.Cleanup(func() { Run = orig })
	dir := t.TempDir()
	add := func(name string) {
		s, err := catalog.LoadStore(dir)
		if err == nil {
			err = Save(s, &catalog.TunnelConfig{Name: name, Role: "iran", Method: "gre", LocalIP: "192.0.2.1", RemoteIP: "192.0.2.2", MTU: 1400})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	add("t")
	if err := RemoveIf(dir, "t", func(*catalog.Store, catalog.TunnelConfig) error { add("office"); return nil }); err != nil {
		t.Fatal(err)
	}
	st, err := catalog.LoadStore(dir)
	if err != nil || len(st.Tunnels) != 1 || st.Tunnels[0].Name != "office" {
		t.Fatalf("%v, %d tunnels", err, len(st.Tunnels))
	}
}
