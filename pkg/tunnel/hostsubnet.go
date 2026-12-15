package tunnel

import (
	"net"
	"sort"
	"strconv"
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

// HostSubnetIndices returns the sorted N of every 10.77.N.0/24 assigned to an
// interface on this host, for the hub's cross-server subnet check.
func HostSubnetIndices() []int {
	out := make([]int, 0)
	for n := range hostSubnets() {
		if n > 0 {
			out = append(out, n)
		}
	}
	sort.Ints(out)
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

// ownInterface reports whether ifc belongs to tunnel name: exactly the
// interfaces scripts/meshgate-kernel.sh creates for it, Dev(name) and
// -r, -x, -6, .<n>, -x.<n>. Other names that merely share the prefix are not
// ours.
func ownInterface(name, ifc string) bool {
	own := Dev(name)
	switch ifc {
	case own, own + "-r", own + "-x", own + "-6":
		return true
	}
	rest, ok := strings.CutPrefix(ifc, own+"-x.")
	if !ok {
		rest, ok = strings.CutPrefix(ifc, own+".")
	}
	if !ok || rest == "" || rest[0] == '0' { // the script numbers lanes 1..16, no leading zeros
		return false
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, _ := strconv.Atoi(rest)
	return n >= 1 && n <= 16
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
