package hub

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/tunnel"
)

// planHub is a hub with two enrolled servers whose metrics are given.
func planHub(t *testing.T, iran, kharej control.HostMetrics) *Hub {
	t.Helper()
	h, err := New(Options{Dir: t.TempDir(), CertSHA256: "00"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	h.st.Nodes["i"] = &NodeRec{ID: "i", Name: "tehran", PublicIP: "10.0.0.1"}
	h.st.Nodes["k"] = &NodeRec{ID: "k", Name: "frankfurt", PublicIP: "10.0.0.2"}
	h.askHost = func(_ context.Context, id string) (control.HostMetrics, error) {
		return map[string]control.HostMetrics{"i": iran, "k": kharej}[id], nil
	}
	return h
}

func bigHost() control.HostMetrics {
	return control.HostMetrics{Cores: 16, MemAvailable: 16 << 30, Caps: []string{control.CapTrial2}}
}

// The contract's lists (docs/testing-design.md) are normative.
func TestTrialPresetsMatchTheContract(t *testing.T) {
	b, err := os.ReadFile("testdata/trial_presets.json")
	if err != nil {
		t.Fatal(err)
	}
	var want struct {
		Presets map[string][]string `json:"trial_presets"`
		Methods []string            `json:"trial_methods"`
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if got := allTrialMethods(); !slices.Equal(got, want.Methods) {
		t.Fatalf("trial methods:\n got %v\nwant %v", got, want.Methods)
	}
	got := trialPresets()
	if len(got) != len(want.Presets) || len(got) != len(trialPresetNames) {
		t.Fatalf("presets: %d, want %d", len(got), len(want.Presets))
	}
	for name, list := range want.Presets {
		if !slices.Equal(got[name], list) {
			t.Errorf("%s:\n got %v\nwant %v", name, got[name], list)
		}
	}
}

func TestTrialValidation(t *testing.T) {
	h := planHub(t, bigHost(), bigHost())
	all := strings.Join(allTrialMethods(), ", ")
	const presets = "shortlist, all, kernel, encrypted, udp, ports, addons"
	for _, c := range []struct {
		name string
		req  TrialRequest
		want string // exact error, or a part of it when it starts with "~"
	}{
		{"unknown method", TrialRequest{Methods: []string{"gre", " Bogus"}}, `unknown method "bogus"; valid methods: ` + all},
		{"SNI method", TrialRequest{Methods: []string{"xray-reality"}}, `method "xray-reality" is known but not testable on an IPv4 trial; valid methods: ` + all},
		{"IPv6 method", TrialRequest{Methods: []string{"sit"}}, `method "sit" is known but not testable on an IPv4 trial; valid methods: ` + all},
		{"blank method", TrialRequest{Methods: []string{"gre", " "}}, "~unknown method"},
		{"unknown preset", TrialRequest{Preset: "Fast"}, `unknown preset "fast"; valid presets: ` + presets},
		{"unknown scope", TrialRequest{Scope: "kernel"}, `unknown preset "kernel"; valid presets: shortlist, all`},
		{"methods and preset", TrialRequest{Methods: []string{"gre"}, Preset: "all"}, "~not both"},
		{"preset and scope", TrialRequest{Preset: "udp", Scope: "all"}, "~not both"},
		{"mode", TrialRequest{Mode: "fast"}, "~valid modes: quick, deep"},
		{"concurrency 5", TrialRequest{Concurrency: 5}, "~concurrency"},
		{"concurrency -1", TrialRequest{Concurrency: -1}, "~concurrency"},
		{"same server", TrialRequest{Kharej: "tehran"}, "~two different servers"},
		{"unknown server", TrialRequest{Kharej: "nowhere"}, "~no server named"},
	} {
		c.req.Iran = "tehran"
		if c.req.Kharej == "" {
			c.req.Kharej = "frankfurt"
		}
		_, err := h.EstimateTrial(c.req)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if part, ok := strings.CutPrefix(c.want, "~"); ok && !strings.Contains(err.Error(), part) || !ok && err.Error() != c.want {
			t.Errorf("%s: %q, want %q", c.name, err, c.want)
		}
		if serr := h.StartTrial(c.req); serr == nil || serr.Error() != err.Error() {
			t.Errorf("%s: start says %v, estimate says %v", c.name, serr, err)
		}
	}
	if h.TrialStatus() != nil || len(h.Pairs()) != 0 {
		t.Fatal("a refused request changed the hub")
	}
}

func TestTrialSelection(t *testing.T) {
	h := planHub(t, bigHost(), bigHost())
	for _, c := range []struct {
		name      string
		req       TrialRequest
		selection string
		count     int
		partial   bool
	}{
		{"default", TrialRequest{}, "shortlist", 36, false},
		{"scope all", TrialRequest{Scope: "all"}, "all", 79, false},
		{"preset all", TrialRequest{Preset: " ALL "}, "all", 79, false},
		{"preset", TrialRequest{Preset: "ports"}, "ports", 11, true},
		{"methods win over scope", TrialRequest{Methods: []string{"gre"}, Scope: "all"}, "custom", 1, true},
		{"duplicates", TrialRequest{Methods: []string{"IPIP", "gre", "ipip ", "gre"}}, "custom", 2, true},
	} {
		c.req.Iran, c.req.Kharej = "tehran", "frankfurt"
		p, err := h.planTrial(t.Context(), c.req)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if p.selection != c.selection || len(p.req.Methods) != c.count || p.partial() != c.partial || p.req.Mode != "quick" {
			t.Errorf("%s: selection %q, %d methods, partial %v, mode %q", c.name, p.selection, len(p.req.Methods), p.partial(), p.req.Mode)
		}
		if c.name == "duplicates" && !slices.Equal(p.req.Methods, []string{"ipip", "gre"}) {
			t.Errorf("order not kept: %v", p.req.Methods)
		}
	}
}

func TestAutoConcurrency(t *testing.T) {
	const gib = 1 << 30
	host := func(cores int, mem uint64) control.HostMetrics {
		return control.HostMetrics{Cores: cores, MemAvailable: mem}
	}
	for cores, want := range map[int]int{0: 1, 1: 1, 2: 1, 3: 2, 4: 2, 5: 3, 6: 3, 7: 3, 8: 4, 64: 4} {
		if got := autoConcurrency(host(cores, 64*gib), host(64, 64*gib)); got != want {
			t.Errorf("%d cores: %d, want %d", cores, got, want)
		}
	}
	for _, c := range []struct {
		mem  uint64
		want int
	}{{0, 1}, {gib - 1, 1}, {gib, 2}, {2*gib - 1, 2}, {2 * gib, 3}, {3*gib - 1, 3}, {3 * gib, 4}} {
		if got := autoConcurrency(host(64, c.mem), host(64, 64*gib)); got != c.want {
			t.Errorf("%d bytes: %d, want %d", c.mem, got, c.want)
		}
	}
	// The weaker server decides, whichever side it is on.
	if a, b := autoConcurrency(host(4, 64*gib), host(16, 64*gib)), autoConcurrency(host(16, 64*gib), host(4, 64*gib)); a != 2 || b != 2 {
		t.Errorf("weaker server: %d and %d, want 2", a, b)
	}
}

func TestTrialEstimate(t *testing.T) {
	const (
		oldIran   = "Iran lacks trial2: concurrency 1, legacy speed test."
		oldKharej = "Kharej lacks trial2: concurrency 1, limited streams and Iran-only live metrics."
		oldBoth   = "Both servers lack trial2: concurrency 1, legacy speed test."
		download  = "First-time add-on downloads may vary (30 s allowed per method)."
		fixed     = "Explicit port mappings require concurrency 1."
	)
	old := control.HostMetrics{Cores: 16, MemAvailable: 16 << 30}
	small := bigHost()
	small.Cores = 4
	three := []string{"gre", "ipip", "tcp"}
	five := []string{"gre", "ipip", "tcp", "ws", "udp"}
	for _, c := range []struct {
		name         string
		iran, kharej control.HostMetrics
		req          TrialRequest
		want         TrialEstimate
	}{
		// 2*3 + ceil(3*3/3) + 3*2.2 = 15.6
		{"quick", bigHost(), bigHost(), TrialRequest{Methods: three, Concurrency: 3}, TrialEstimate{3, 3, 16, []string{}}},
		// 2*5 + ceil(15/2) + 5*2.2 = 29
		{"auto", small, bigHost(), TrialRequest{Methods: five}, TrialEstimate{5, 2, 29, []string{}}},
		// 10 + ceil(15/4) + 11
		{"explicit over auto", small, small, TrialRequest{Methods: five, Concurrency: 4}, TrialEstimate{5, 4, 25, []string{}}},
		{"no more workers than methods", bigHost(), bigHost(), TrialRequest{Methods: three[:1]}, TrialEstimate{1, 1, 8, []string{}}},
		// first pass 2*5 + ceil(50/4) + 5*62, confirm 2*3 + ceil(30/3) + 3*62
		{"deep", bigHost(), bigHost(), TrialRequest{Methods: five, Mode: "deep"}, TrialEstimate{5, 4, 535, []string{}}},
		// 2 + 3 + 2.2 + 30
		{"add-on", bigHost(), bigHost(), TrialRequest{Methods: []string{"frp"}}, TrialEstimate{1, 1, 38, []string{download}}},
		// 2*3 + 9 + 3*50
		{"old Iran", old, bigHost(), TrialRequest{Methods: three, Concurrency: 4}, TrialEstimate{3, 1, 165, []string{oldIran}}},
		{"old Kharej", bigHost(), old, TrialRequest{Methods: three}, TrialEstimate{3, 1, 22, []string{oldKharej}}},
		{"both old", old, old, TrialRequest{Methods: three}, TrialEstimate{3, 1, 165, []string{oldBoth}}},
		{"mapping", bigHost(), bigHost(), TrialRequest{Methods: three, Ports: []string{"443=8443"}}, TrialEstimate{3, 1, 22, []string{fixed}}},
		{"two ports", bigHost(), bigHost(), TrialRequest{Methods: three, Ports: []string{"443", "444"}}, TrialEstimate{3, 1, 22, []string{fixed}}},
	} {
		h := planHub(t, c.iran, c.kharej)
		c.req.Iran, c.req.Kharej = "tehran", "frankfurt"
		if c.req.Ports == nil {
			c.req.Ports = []string{"40080"}
		}
		got, err := h.EstimateTrial(c.req)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(c.want)
		if string(a) != string(b) {
			t.Errorf("%s:\n got %s\nwant %s", c.name, a, b)
		}
	}
}

// Every testable method has a row in the conflict table; a method added later
// without one runs alone.
func TestConflictCoverage(t *testing.T) {
	for _, m := range allTrialMethods() {
		if _, ok := trialConflicts[m]; !ok {
			t.Errorf("%s has no conflict class", m)
		}
	}
	for m := range trialConflicts {
		if !slices.Contains(allTrialMethods(), m) {
			t.Errorf("%s is in the conflict table but not testable", m)
		}
	}
	if !slices.Contains(conflictKeys("from-the-future"), "alone") {
		t.Error("an unknown method may run next to others")
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"gre", "xgre", true}, {"xfrm-ipsec", "gretap", true}, {"xfrm-ipsec", "vti", true}, {"6to4", "6to4-gre", true},
		{"ipip", "gue-ipip", true}, {"ipip", "vti", true}, {"icmp", "pingtunnel", true}, {"faketcp", "paqet", true}, {"waterwall", "tcp", true},
		{"tcp", "udp2raw", true}, {"gre", "ipip", false}, {"tcp", "udp", false}, {"vxlan", "geneve", false}, {"tcp", "ws", false},
	} {
		if got := conflicts(c.a, c.b); got != c.want {
			t.Errorf("conflicts(%s, %s) = %v", c.a, c.b, got)
		}
		if conflicts(c.a, c.b) != conflicts(c.b, c.a) {
			t.Errorf("conflicts(%s, %s) is not symmetric", c.a, c.b)
		}
	}
	// Methods whose default port does not follow the subnet index share a class
	// when the port is the same.
	byPort := map[int]string{}
	for _, name := range allTrialMethods() {
		port := func(index int) int {
			tc := catalog.TunnelConfig{Method: name, Role: "iran", Index: index, LocalIP: "10.0.0.1", RemoteIP: "10.0.0.2", Name: "x", Ports: []string{"40080"}}
			if err := tunnel.Normalize(&tc, nil); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return tc.Port
		}
		p := port(7)
		if p == 0 || p != port(9) {
			continue
		}
		if other := byPort[p]; other != "" && !conflicts(name, other) {
			t.Errorf("%s and %s both use port %d", name, other, p)
		}
		byPort[p] = name
	}
	if len(byPort) < 5 {
		t.Errorf("only %d fixed ports found: %v", len(byPort), byPort)
	}
}
