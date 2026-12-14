package addon

import (
	"encoding/json"
	"net"
	"strconv"
)

// paqet (MIT): KCP carried in hand-crafted TCP packets sent with raw sockets,
// so the link sees TCP while neither side runs a kernel TCP connection.
// Direct: Iran's client dials the Kharej server. Both sides pin their port with
// Plan.RawTCP (nftables NOTRACK + RST drop). Static binary; no upstream
// checksums: pinned to the assets downloaded 2026-12-14. Upstream marks it alpha.
func init() {
	const v = "1.0.0-alpha.21"
	Register(Spec{Name: "paqet", Title: "paqet (KCP over raw crafted TCP packets)", Version: v, License: "MIT", Topology: Direct,
		Assets: map[string]Asset{
			"linux/amd64": {URL: gh("hanselime/paqet", "v"+v, "paqet-linux-amd64-v"+v+".tar.gz"),
				SHA256: "4f2f69e0493746726598485ef18df43372470a1514f8021594137e522f0f4fc7", Member: "paqet_linux_amd64", Format: FormatTarGz},
			"linux/arm64": {URL: gh("hanselime/paqet", "v"+v, "paqet-linux-arm64-v"+v+".tar.gz"),
				SHA256: "be5c7b35a0a93832063e1dc7fddeb76d4597fb9de76abdfdf7b8574b775e3885", Member: "paqet_linux_arm64", Format: FormatTarGz},
		},
		Render: renderPaqet,
	})
}

func renderPaqet(s Side) (Plan, error) {
	if err := needForwards(s, "paqet"); err != nil {
		return Plan{}, err
	}
	rt, err := routeTo(s.RemoteIP)
	if err != nil {
		return Plan{}, err
	}
	port := strconv.Itoa(s.Port)
	// Both sides use the tunnel port, so the firewall exemption is exact.
	network := map[string]any{"interface": rt.Dev,
		"ipv4": map[string]any{"addr": net.JoinHostPort(rt.Src, port), "router_mac": rt.NextHopMAC}}
	kcp := map[string]any{"mode": "fast", "block": "aes-128-gcm", "key": s.Secret}
	cfg := map[string]any{"log": map[string]any{"level": "warn"}, "network": network,
		"transport": map[string]any{"protocol": "kcp", "conn": 1, "kcp": kcp}}
	if s.Iran() {
		cfg["role"] = "client"
		cfg["server"] = map[string]any{"addr": net.JoinHostPort(s.RemoteIP, port)}
		var fw []map[string]any
		for _, f := range s.Forwards {
			for _, proto := range []string{"tcp", "udp"} {
				fw = append(fw, map[string]any{"listen": net.JoinHostPort("0.0.0.0", strconv.Itoa(f.Listen)),
					"target": net.JoinHostPort(s.ForwardHost, strconv.Itoa(f.Target)), "protocol": proto})
			}
		}
		cfg["forward"] = fw
	} else {
		cfg["role"] = "server"
		cfg["listen"] = map[string]any{"addr": ":" + port}
	}
	b, err := json.MarshalIndent(cfg, "", "  ") // JSON is valid YAML; no value can become structure
	if err != nil {
		return Plan{}, err
	}
	return Plan{Files: map[string][]byte{"paqet.yaml": b}, Args: []string{"run", "-c", "paqet.yaml"}, RawTCP: []int{s.Port}}, nil
}
