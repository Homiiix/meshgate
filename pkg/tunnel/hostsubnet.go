package tunnel

import "net"

// hostSubnets returns the N of every 10.77.N.0/24 already assigned to an
// interface on this host, by MeshGate or anything else. A variable so tests
// can stub it.
var hostSubnets = func() map[int]bool {
	out := map[int]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ip := ipn.IP.To4(); ip != nil && ip[0] == 10 && ip[1] == 77 {
			out[int(ip[2])] = true
		}
	}
	return out
}
