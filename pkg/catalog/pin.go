package catalog

import "net"

// A pinned tunnel (PinIPs) uses exactly LocalIP and RemoteIP: it sends from
// and listens on that address of this server only, takes packets only from
// that address of the peer, and offers its forwarded ports on that address
// only. So a server with several addresses can run a tunnel on each.

// PinsIPs reports whether a method can be kept to one address on each server.
// Add-on tools listen on every address and let the system choose the source,
// and so do the kernel's WireGuard and GENEVE sockets.
func PinsIPs(method string) bool {
	m, ok := LookupMethod(method)
	return ok && !m.Addon() && !m.IPv6Underlay && m.Name != "wireguard" && m.Name != "geneve"
}

// PortsOnIP reports whether a method can offer its forwarded ports on one
// address only. Add-on tools listen on every address.
func PortsOnIP(method string) bool {
	m, ok := LookupMethod(method)
	return ok && !m.Addon()
}

// ForwardBind is the address of this server that the forwarded ports are
// offered on; "" means all of them.
func (tc TunnelConfig) ForwardBind() string {
	switch {
	case tc.ForwardHost != "" || tc.Role != "iran":
		return tc.ForwardHost
	case tc.PortIP != "":
		return tc.PortIP
	case tc.PinIPs && net.ParseIP(tc.LocalIP).To4() != nil:
		return tc.LocalIP
	}
	return ""
}

// SharesForwardAddress reports whether the forwarded ports of two tunnels on
// one server meet: a port can be used twice only on two different addresses.
func (tc TunnelConfig) SharesForwardAddress(o TunnelConfig) bool {
	a, b := net.ParseIP(tc.ForwardBind()), net.ParseIP(o.ForwardBind())
	every := func(ip net.IP) bool { return ip == nil || ip.IsUnspecified() }
	return every(a) || every(b) || a.Equal(b)
}
