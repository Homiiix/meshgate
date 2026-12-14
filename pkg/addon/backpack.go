package addon

import (
	"fmt"
	"strings"
)

// BackPack (github.com/AminMGMT/BackPack, AGPL-3.0): a Go reverse tunnel built
// for Iran <-> abroad. One pinned binary, run as `backpack -c tunnel.toml`;
// MeshGate offers several of its transports as separate methods. All are
// reverse: Kharej dials Iran on the tunnel port.
var backpackTransports = map[string]struct {
	transport, title, summary string
}{
	"backpack":      {"stealth", "BackPack TCP + Stealth (Noise, no fingerprint)", "Kharej dials Iran; Noise-encrypted TCP that looks like random bytes. Best default under heavy filtering."},
	"backpack-kcp":  {"kcp", "BackPack UDP + KCP + FEC", "Kharej dials Iran over UDP; forward error correction repairs loss instantly. For lossy routes and gaming."},
	"backpack-pck":  {"pck", "BackPack TCP + PCK (no kernel TCP stack)", "Hand-built TCP segments that bypass conntrack and netfilter. For links where plain TCP connects then stalls."},
	"backpack-wss":  {"wssmux", "BackPack WSS Mux (WebSocket over TLS)", "Looks like HTTPS WebSocket traffic; works where only web ports pass, CDN-capable."},
	"backpack-icmp": {"xdi", "BackPack xDi (tunnel inside ICMP ping)", "Last resort when TCP and UDP are filtered but ping is not. Slow."},
}

// BackpackMethods lists the method names in a stable order (catalog, menus).
var BackpackMethods = []string{"backpack", "backpack-kcp", "backpack-pck", "backpack-wss", "backpack-icmp"}

func init() {
	const v = "2.0.0"
	assets := map[string]Asset{
		"linux/amd64": {URL: gh("AminMGMT/BackPack", "v"+v, "backpack_linux_amd64.tar.gz"),
			SHA256: "6e38749a1d749cbf11eb293457ddc94142a96659350acf6047fc7ef44a6115d3", Member: "backpack", Format: FormatTarGz},
		"linux/arm64": {URL: gh("AminMGMT/BackPack", "v"+v, "backpack_linux_arm64.tar.gz"),
			SHA256: "7f709943079b257856349ddbb370cdd1b386ea7059e11584d9ae1fcab40616fe", Member: "backpack", Format: FormatTarGz},
	}
	for _, name := range BackpackMethods {
		t := backpackTransports[name]
		Register(Spec{Name: name, Title: t.title, Version: v, License: "AGPL-3.0", Topology: Reverse,
			Assets: assets, Render: renderBackpack(t.transport)})
	}
}

func renderBackpack(transport string) func(Side) (Plan, error) {
	return func(s Side) (Plan, error) {
		if err := needForwards(s, "backpack"); err != nil {
			return Plan{}, err
		}
		var b strings.Builder
		if s.Iran() {
			fmt.Fprintf(&b, "[server]\nbind_addr = \"0.0.0.0:%d\"\n", s.Port)
		} else {
			fmt.Fprintf(&b, "[client]\nremote_addr = \"%s:%d\"\n", s.RemoteIP, s.Port)
		}
		fmt.Fprintf(&b, "transport = %q\ntoken = %q\n", transport, s.Secret)
		// Refuse pre-2.0 handshakes that send the token in the clear; no
		// unauthenticated monitor page; MeshGate owns the host's sysctl tuning.
		b.WriteString("peer_auth = \"required\"\nweb_port = 0\nskip_optz = true\nlog_level = \"warn\"\nnodelay = true\n")
		if s.Iran() {
			// v2.0.0 reads accept_udp; port_protocol only exists after it.
			b.WriteString("accept_udp = true\nports = [")
			for i, f := range s.Forwards {
				if i > 0 {
					b.WriteString(", ")
				}
				fmt.Fprintf(&b, "\"%d=%s:%d\"", f.Listen, s.ForwardHost, f.Target)
			}
			b.WriteString("]\n")
		}
		return Plan{Files: map[string][]byte{"tunnel.toml": []byte(b.String())}, Args: []string{"-c", "tunnel.toml"}}, nil
	}
}
