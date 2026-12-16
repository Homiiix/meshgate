package tunnel

import (
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

// Every interface meshgate-kernel.sh creates must fit Linux's 15 characters.
// The real failure: xgre-ip for the trial tunnel tr-5349547 needed
// mg-tr-5349547-x.1 (17) and the kernel refused it at start.
func TestInterfaceNamesFitLinuxLimit(t *testing.T) {
	cases := []struct {
		name, method string
		lanes        int
		ok           bool
	}{
		{"tr-5349547", "xgre-ip", 0, false}, // the reported failure
		{"tr-53495", "xgre-ip", 0, true},    // new trial names: mg-tr-53495-x.3
		{"tr-53495", "xgre-ip", 9, true},    // mg-tr-53495-x.8 (15)
		{"tr-53495", "xgre-ip", 16, false},  // mg-tr-53495-x.15 (16)
		{"abcdefghij", "gre", 10, true},     // mg-abcdefghij.9 (15)
		{"abcdefghij", "gre", 11, false},    // mg-abcdefghij.10 (16)
		{"abcdefghij", "gretap", 0, true},
		{"abcdefghij", "ecmp-lanes", 0, true}, // 4 lanes: .3
	}
	for _, c := range cases {
		err := CheckDevNames(c.name, c.method, c.lanes)
		if (err == nil) != c.ok {
			t.Errorf("%s %s lanes=%d: err=%v, want ok=%v (longest %s)", c.name, c.method, c.lanes, err, c.ok, LongestDev(c.name, c.method, c.lanes))
		}
		if d := LongestDev(c.name, c.method, c.lanes); c.ok && len(d) > 15 {
			t.Errorf("%s: %s is %d characters", c.name, d, len(d))
		}
	}
	err := CheckDevNames("tr-5349547", "xgre-ip", 0)
	if err == nil || !strings.Contains(err.Error(), "at most 8 characters") {
		t.Fatalf("message should say how long the name may be: %v", err)
	}
}

// Normalize refuses such a tunnel when it is created, instead of saving it
// and failing at start.
func TestNormalizeRefusesTooLongInterfaceNames(t *testing.T) {
	tc := catalog.TunnelConfig{Name: "tr-5349547", Method: "xgre-ip", Role: "iran", RemoteIP: "192.0.2.2", LocalIP: "192.0.2.1", Index: 3}
	if err := Normalize(&tc, nil); err == nil || !strings.Contains(err.Error(), "15 characters") {
		t.Fatalf("Normalize accepted %s: %v", LongestDev(tc.Name, tc.Method, tc.Lanes), err)
	}
}

// A multi-lane tunnel's peer answers on whichever lane its ECMP route picks;
// a probe bound to the first lane device would miss those replies (ecmp-lanes
// and xgre failed every trial). Such probes bind to the tunnel address.
func TestPeerProbeBindingForLanes(t *testing.T) {
	for _, c := range []struct {
		tc   catalog.TunnelConfig
		want string
	}{
		{catalog.TunnelConfig{Name: "a", Method: "gre", Lanes: 1, TunLocal4: "10.77.3.1"}, "mg-a"},
		{catalog.TunnelConfig{Name: "b", Method: "ecmp-lanes", Lanes: 4, TunLocal4: "10.77.4.1"}, "10.77.4.1"},
		{catalog.TunnelConfig{Name: "c", Method: "xgre", Lanes: 4, TunLocal4: "10.77.5.1"}, "10.77.5.1"},
		{catalog.TunnelConfig{Name: "d", Method: "xgre-ip", Lanes: 4, TunLocal4: "10.77.6.1"}, "mg-d"}, // one ipip device on top
	} {
		if got := PingFrom(c.tc); got != c.want {
			t.Errorf("%s (%s, %d lanes): %q, want %q", c.tc.Name, c.tc.Method, c.tc.Lanes, got, c.want)
		}
	}
}
