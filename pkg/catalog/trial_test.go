package catalog

import "testing"

func TestTrialUDP(t *testing.T) {
	for name, want := range map[string]bool{
		"wireguard": true, "vxlan": true, "quic-v1": true, "game-kcp": true, "game-dtls": true, "udp": true,
		"hysteria2": true, "backhaul-ipx-udp": true,
		"gre": false, "l2tpv3": false, "tcp": false, "faketcp": false, "icmp": false, "udp2raw": false, "backhaul": false, "pck": false,
	} {
		m, ok := LookupMethod(name)
		if !ok {
			t.Fatalf("no method %s", name)
		}
		if got := TrialUDP(m); got != want {
			t.Errorf("TrialUDP(%s) = %v", name, got)
		}
	}
}
