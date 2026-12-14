package tunnel

import (
	"net"
	"strings"
)

// hostSubnets returns the N of every 10.77.N.0/24 assigned to an interface on
// this host, by MeshGate or anything else. A variable so tests can stub it.
var hostSubnets = func() map[int]bool { return subnetsOn(func(string) bool { return true }) }

// ownSubnets returns the 10.77.N subnets on this tunnel's own interfaces
// (Dev(name) and its "-r"/".N" companions), so redeploying a running tunnel
// does not see its own subnet as taken.
var ownSubnets = func(name string) map[int]bool {
	own := Dev(name)
	return subnetsOn(func(ifc string) bool {
		return ifc == own || strings.HasPrefix(ifc, own+"-") || strings.HasPrefix(ifc, own+".")
	})
}

func subnetsOn(match func(ifc string) bool) map[int]bool {
	out := map[int]bool{}
	ifs, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifs {
		if !match(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip := ipn.IP.To4(); ip != nil && ip[0] == 10 && ip[1] == 77 {
					out[int(ip[2])] = true
				}
			}
		}
	}
	return out
}

// subnetIndex is the N a kernel tunnel will use: from its 10.77.N address
// when the link carries one, else from its index.
func subnetIndex(local4 string, index int) int {
	if ip := net.ParseIP(local4).To4(); ip != nil && ip[0] == 10 && ip[1] == 77 {
		return int(ip[2])
	}
	return index
}
