package webpanel

import (
	"testing"

	"meshgate/pkg/catalog"
)

// The panel does not know chosen IPs; an edit there must not drop them.
func TestPanelEditKeepsChosenIPs(t *testing.T) {
	c, st, _ := setup(t)
	c.login(st.PanelCode)
	body := map[string]any{"role": "iran", "name": "x", "method": "gre", "remote_ip": "203.0.113.5", "local_ip": "198.51.100.1", "mtu": 1400, "ports": []string{"443"}, "pin_ips": true, "port_ip": "198.51.100.2"}
	if res, out := c.do("POST", "/api/tunnels", body); res.StatusCode != 200 {
		t.Fatalf("create: %v", out)
	}
	delete(body, "pin_ips")
	delete(body, "port_ip")
	body["mtu"] = 1300
	if res, out := c.do("PUT", "/api/tunnels/x", body); res.StatusCode != 200 {
		t.Fatalf("update: %v", out)
	}
	saved, _ := catalog.LoadStore(st.Dir)
	if tc := saved.Tunnels[0]; !tc.PinIPs || tc.PortIP != "198.51.100.2" || tc.MTU != 1300 {
		t.Errorf("pinned %v, MTU %d; ports now on %q", tc.PinIPs, tc.MTU, tc.ForwardBind())
	}
}
