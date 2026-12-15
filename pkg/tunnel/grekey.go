package tunnel

import (
	"encoding/json"
	"fmt"
	"net"

	"meshgate/pkg/catalog"
)

// Linux allows one keyless GRE device of a kind per (local, remote) address
// pair: a second one fails with "RTNETLINK answers: File exists". Plain GRE is
// keyless by default (MikroTik and other routers expect that), so a new GRE
// tunnel between two servers that already have one - the owner's own tunnel or
// an older MeshGate tunnel - gets a key instead. The choice travels in the
// setup link (GREKeyed) and both ends derive the same key from the index.

// keyableGREKind returns the kernel link kind of a method whose main device is
// a single keyless GRE, or "" when the method needs no key decision.
func keyableGREKind(method string) string {
	switch method {
	case "gre", "fou-gre":
		return "gre"
	case "gretap":
		return "gretap"
	case "ip6gre":
		return "ip6gre"
	case "ip6gretap":
		return "ip6gretap"
	}
	return ""
}

// methodGREKind is the kernel kind of every method that brings up a GRE
// device between the tunnel's public addresses (keyed or not).
func methodGREKind(method string) string {
	switch method {
	case "xgre", "ecmp-lanes", "xfrm-ipsec":
		return "gre"
	}
	return keyableGREKind(method)
}

// greLink is one GRE-family device on this host.
type greLink struct {
	Name, Local, Remote string
	Keyed               bool
}

// hostGRELinks lists this host's devices of one GRE kind. A variable so tests
// can stub it.
var hostGRELinks = func(kind string) []greLink {
	out, err := Run("ip", "-d", "-j", "link", "show", "type", kind)
	if err != nil || out == "" {
		return nil
	}
	var links []struct {
		Name string `json:"ifname"`
		Info struct {
			Kind string `json:"info_kind"`
			Data struct {
				Local  string `json:"local"`
				Remote string `json:"remote"`
				IKey   string `json:"ikey"`
				OKey   string `json:"okey"`
			} `json:"info_data"`
		} `json:"linkinfo"`
	}
	if json.Unmarshal([]byte(out), &links) != nil {
		return nil
	}
	var res []greLink
	for _, l := range links {
		d := l.Info.Data
		res = append(res, greLink{Name: l.Name, Local: d.Local, Remote: d.Remote, Keyed: d.IKey != "" || d.OKey != ""})
	}
	return res
}

func sameIP(a, b string) bool {
	x, y := net.ParseIP(a), net.ParseIP(b)
	return x != nil && y != nil && x.Equal(y)
}

// keylessGREBetween names another keyless GRE device of kind between local and
// remote: a host device (not one of this tunnel's own) or another tunnel in
// the store. "" when there is none.
func keylessGREBetween(name, kind, local, remote string, others []catalog.TunnelConfig) string {
	for _, l := range hostGRELinks(kind) {
		if !l.Keyed && sameIP(l.Local, local) && sameIP(l.Remote, remote) && !ownInterface(name, l.Name) {
			return l.Name
		}
	}
	for _, o := range others {
		if o.Name != name && o.GREKey == 0 && methodGREKind(o.Method) == kind && sameIP(o.LocalIP, local) && sameIP(o.RemoteIP, remote) {
			return "tunnel " + o.Name
		}
	}
	return ""
}

// decideGREKey is called once, when a new tunnel is created on this server.
// A plain GRE that would collide with another keyless GRE between the same
// two servers is keyed; xfrm-ipsec is refused, because its policy selects all
// GRE between the two addresses and would also capture the other tunnel.
func decideGREKey(tc *catalog.TunnelConfig, others []catalog.TunnelConfig) error {
	kind := methodGREKind(tc.Method)
	if kind == "" || tc.GREKey != 0 {
		return nil
	}
	other := keylessGREBetween(tc.Name, kind, tc.LocalIP, tc.RemoteIP, others)
	if other == "" {
		return nil
	}
	if tc.Method == "xfrm-ipsec" {
		return fmt.Errorf("another GRE (%s) already joins these two servers; xfrm-ipsec would also encrypt its traffic and remove it with this tunnel. Use wireguard or vti instead", other)
	}
	if keyableGREKind(tc.Method) == "" {
		return nil
	}
	tc.GREKeyed = true
	tc.GREKey = greKeyFor(tc.Index)
	return nil
}

// greKeyFor is the key a keyed plain GRE uses: the same Index*16 base the
// multi-lane methods use, so keys of different tunnels never overlap.
func greKeyFor(index int) uint32 {
	return uint32(max(index, 1)) * 16
}
