package tunnel

import (
	"encoding/json"
	"fmt"
	"net"

	"meshgate/pkg/catalog"
)

// Linux allows only one keyless device of some kinds per (local, remote)
// address pair: a second one fails with "RTNETLINK answers: File exists".
// Plain GRE is keyless by default (MikroTik and other routers expect that), so
// a new GRE tunnel between two servers that already have one - the owner's own
// tunnel or an older MeshGate tunnel - gets a key instead. IPIP and SIT have no
// key field at all, so a colliding tunnel in those families uses a keyed GRE
// outer carrier instead (it can carry IPv4 or IPv6 payloads equally well).
// The choice travels in the setup link (GREKeyed) and both ends derive the same
// key from the index.

// keyableGREKind returns the kernel link kind of a method whose main device is
// a single GRE link that can carry a key directly, or "" otherwise.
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

// keyedGRECarrier reports methods whose IPv4 underlay device (SIT or IPIP) has
// no key field; when it would collide they switch to a keyed GRE carrier
// instead of failing.
func keyedGRECarrier(method string) bool {
	switch method {
	case "sit", "6to4", "6to4-gre", "ipip", "gue-ipip", "ipip6", "ip6ip6":
		return true
	}
	return false
}

// outerTunnelKind is the kernel kind of the tunnel's raw IPv4 underlay device.
// Methods sharing a kind with the same local/remote addresses collide unless
// the new one is keyed (or switched to a keyed GRE carrier).
func outerTunnelKind(method string) string {
	switch method {
	case "xgre", "ecmp-lanes", "xfrm-ipsec":
		return "gre"
	case "sit", "6to4", "6to4-gre":
		return "sit"
	case "ipip", "gue-ipip":
		return "ipip"
	case "ipip6", "ip6ip6":
		return "ip6tnl"
	}
	return keyableGREKind(method)
}

func canKeyOuter(method string) bool {
	return keyableGREKind(method) != "" || keyedGRECarrier(method)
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

// keylessGREBetween names another keyless underlay device of kind between local
// and remote: a host device (not one of this tunnel's own) or another tunnel in
// the store. "" when there is none.
func keylessGREBetween(name, kind, local, remote string, others []catalog.TunnelConfig) string {
	for _, l := range hostGRELinks(kind) {
		if !l.Keyed && sameIP(l.Local, local) && sameIP(l.Remote, remote) && !ownInterface(name, l.Name) {
			return l.Name
		}
	}
	for _, o := range others {
		if o.Name != name && o.GREKey == 0 && outerTunnelKind(o.Method) == kind && sameIP(o.LocalIP, local) && sameIP(o.RemoteIP, remote) {
			return "tunnel " + o.Name
		}
	}
	return ""
}

// decideGREKey is called once, when a new tunnel is created on this server.
// A plain GRE that would collide with another keyless GRE between the same
// two servers is keyed; SIT/IPIP/IP6TNL families without a key field switch to
// a keyed GRE carrier; xfrm-ipsec is refused, because its policy selects all
// GRE between the two addresses and would also capture the other tunnel.
func decideGREKey(tc *catalog.TunnelConfig, others []catalog.TunnelConfig) error {
	kind := outerTunnelKind(tc.Method)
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
	if !canKeyOuter(tc.Method) {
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
