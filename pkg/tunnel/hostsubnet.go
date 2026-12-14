package tunnel

import (
	"net"
	"strings"
)

// hostSubnets returns the N of every 10.77.N.0/24 assigned to an interface on
// this host, by MeshGate or anything else. A variable so tests can stub it.
var hostSubnets = func() map[int]bool {
	out := map[int]bool{}
	for n := range subnetOwners() {
		out[n] = true
	}
	return out
}

// subnetOwners maps each 10.77.N in use on this host to the interfaces that
// carry it. A variable so tests can stub it.
var subnetOwners = func() map[int][]string {
	out := map[int][]string{}
	ifs, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip := ipn.IP.To4(); ip != nil && ip[0] == 10 && ip[1] == 77 {
					out[int(ip[2])] = append(out[int(ip[2])], ifc.Name)
				}
			}
		}
	}
	return out
}

// ownInterface reports whether ifc belongs to tunnel name (Dev(name) or its
// "-r"/".N" companions).
func ownInterface(name, ifc string) bool {
	own := Dev(name)
	return ifc == own || strings.HasPrefix(ifc, own+"-") || strings.HasPrefix(ifc, own+".")
}

// subnetTakenByOthers reports whether 10.77.n is used on this host by any
// interface other than tunnel name's own: a redeploy reuses its own subnet,
// but a foreign interface on it blocks even when the own one is there too.
func subnetTakenByOthers(name string, n int) bool {
	if !hostSubnets()[n] {
		return false
	}
	owners := subnetOwners()[n]
	if len(owners) == 0 {
		return true // in use, owner unknown: assume someone else
	}
	for _, o := range owners {
		if !ownInterface(name, o) {
			return true
		}
	}
	return false
}

// subnetIndex is the N a kernel tunnel will use: from its 10.77.N address
// when the link carries one, else from its index.
func subnetIndex(local4 string, index int) int {
	if ip := net.ParseIP(local4).To4(); ip != nil && ip[0] == 10 && ip[1] == 77 {
		return int(ip[2])
	}
	return index
}
