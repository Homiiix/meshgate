package l4

import "testing"

// TestForwardAddrHonoursTheBindScope covers the group case: a member tunnel must
// be reachable only on loopback so the group's port stays the single entry.
func TestForwardAddrHonoursTheBindScope(t *testing.T) {
	all := &Config{}
	if got := all.forwardAddr(443); got != ":443" {
		t.Fatalf("default bind = %q, want :443 (every interface)", got)
	}
	if u := all.forwardUDPAddr(443); u.IP != nil || u.Port != 443 {
		t.Fatalf("default udp bind = %v, want :443", u)
	}

	loop := &Config{ForwardHost: "127.0.0.1"}
	if got := loop.forwardAddr(8443); got != "127.0.0.1:8443" {
		t.Fatalf("loopback bind = %q", got)
	}
	if u := loop.forwardUDPAddr(8443); u.IP.String() != "127.0.0.1" || u.Port != 8443 {
		t.Fatalf("loopback udp bind = %v", u)
	}

	v6 := &Config{ForwardHost: "::1"}
	if got := v6.forwardAddr(9000); got != "[::1]:9000" {
		t.Fatalf("ipv6 bind = %q, want [::1]:9000", got)
	}
}
