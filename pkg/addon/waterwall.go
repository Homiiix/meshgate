package addon

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// WaterWall (MPL-2.0, C): node-chain tunnel engine popular in Iran. MeshGate
// renders its reverse tunnel: Kharej's ReverseClient keeps a pool of
// pre-opened, ChaCha20-Poly1305-encrypted TCP links to Iran; Iran pairs each
// user connection on a forwarded port with one of them (Bridge pairs join the
// halves). One chain per forward, each on its own reverse port Port+i.
// Upstream publishes no checksums: pinned to the assets downloaded 2026-12-14
// (the "old-cpu" builds, which run on any x86-64/arm64 VPS).
// Its startup tuning is off (tcp-tune, BBR, splice): splice raises the
// system-wide fs.pipe-user-pages-soft, and MeshGate owns host tuning.
func init() {
	const v = "1.6.3"
	Register(Spec{Name: "waterwall", Title: "WaterWall reverse (encrypted, pooled links)", Version: v, License: "MPL-2.0", Topology: Reverse,
		Assets: map[string]Asset{
			"linux/amd64": {URL: gh("radkesvat/WaterWall", "v"+v, "Waterwall-linux-gcc-x64-old-cpu.zip"),
				SHA256: "62d6252a255f4431dc3dd43baa3a6b80559db44eadac94d3ad9028293933372d", Member: "Waterwall", Format: FormatZip},
			"linux/arm64": {URL: gh("radkesvat/WaterWall", "v"+v, "Waterwall-linux-gcc-arm64-old-cpu.zip"),
				SHA256: "c2f713bdf08c39473a08de9faba52b528ac8b2d1497e3d59a36c8833607fdc31", Member: "Waterwall", Format: FormatZip},
		},
		Render: renderWaterwall,
	})
}

type wwNode = map[string]any

func renderWaterwall(s Side) (Plan, error) {
	if err := needForwards(s, "waterwall"); err != nil {
		return Plan{}, err
	}
	if s.Port+2*len(s.Forwards)-1 > 65535 {
		return Plan{}, fmt.Errorf("waterwall uses ports %d..%d; pick a lower tunnel port", s.Port, s.Port+2*len(s.Forwards)-1)
	}
	if err := forwardsOutside(s, "waterwall", s.Port, s.Port+2*len(s.Forwards)-1); err != nil {
		return Plan{}, err
	}
	// WaterWall caps the KDF password at 32 bytes: use a 32-hex-char derived key.
	enc := map[string]any{"algorithm": "chacha20-poly1305", "password": hex.EncodeToString(derive(s.Secret, "waterwall/key")[:16]),
		"salt": hex.EncodeToString(derive(s.Secret, "waterwall/salt")[:16])}
	rev := map[string]any{"reverse-secret-length": 64, "reverse-secret": hex.EncodeToString(derive(s.Secret, "waterwall/reverse")[:32])}
	cli := map[string]any{"minimum-unused": 8}
	for k, v := range rev {
		cli[k] = v
	}
	var nodes []wwNode
	// ReverseServer carries only TCP lines, so each forward gets two chains:
	// TCP on reverse port Port+i, and UDP wrapped in UdpOverTcp on Port+n+i.
	for i, f := range s.Forwards {
		for _, udp := range []bool{false, true} {
			proto, rport := "tcp", s.Port+i
			if udp {
				proto, rport = "udp", s.Port+len(s.Forwards)+i
			}
			n := func(name string) string { return fmt.Sprintf("%s-%s-%d", name, proto, i) }
			if s.Iran() {
				if udp {
					nodes = append(nodes,
						wwNode{"name": n("users"), "type": "UdpListener", "settings": wwNode{"address": "0.0.0.0", "port": f.Listen}, "next": n("wrap")},
						wwNode{"name": n("wrap"), "type": "UdpOverTcpClient", "next": n("bridge-users")})
				} else {
					nodes = append(nodes,
						wwNode{"name": n("users"), "type": "TcpListener", "settings": wwNode{"address": "0.0.0.0", "port": f.Listen, "nodelay": true}, "next": n("bridge-users")})
				}
				nodes = append(nodes,
					wwNode{"name": n("bridge-users"), "type": "Bridge", "settings": wwNode{"pair": n("bridge-reverse")}},
					wwNode{"name": n("links"), "type": "TcpListener", "settings": wwNode{"address": "0.0.0.0", "port": rport, "nodelay": true}, "next": n("decrypt")},
					wwNode{"name": n("decrypt"), "type": "EncryptionServer", "settings": enc, "next": n("reverse")},
					wwNode{"name": n("reverse"), "type": "ReverseServer", "settings": rev, "next": n("bridge-reverse")},
					wwNode{"name": n("bridge-reverse"), "type": "Bridge", "settings": wwNode{"pair": n("bridge-users")}},
				)
				continue
			}
			nodes = append(nodes,
				wwNode{"name": n("bridge-reverse"), "type": "Bridge", "settings": wwNode{"pair": n("bridge-service")}, "next": n("reverse")},
				wwNode{"name": n("reverse"), "type": "ReverseClient", "settings": cli, "next": n("encrypt")},
				wwNode{"name": n("encrypt"), "type": "EncryptionClient", "settings": enc, "next": n("to-iran")},
				wwNode{"name": n("to-iran"), "type": "TcpConnector", "settings": wwNode{"address": s.RemoteIP, "port": rport, "nodelay": true}},
			)
			if udp {
				nodes = append(nodes,
					wwNode{"name": n("bridge-service"), "type": "Bridge", "settings": wwNode{"pair": n("bridge-reverse")}, "next": n("unwrap")},
					wwNode{"name": n("unwrap"), "type": "UdpOverTcpServer", "next": n("service")},
					wwNode{"name": n("service"), "type": "UdpConnector", "settings": wwNode{"address": s.ForwardHost, "port": f.Target}})
			} else {
				nodes = append(nodes,
					wwNode{"name": n("bridge-service"), "type": "Bridge", "settings": wwNode{"pair": n("bridge-reverse")}, "next": n("service")},
					wwNode{"name": n("service"), "type": "TcpConnector", "settings": wwNode{"address": s.ForwardHost, "port": f.Target, "nodelay": true}})
			}
		}
	}
	nodesJSON, err := json.MarshalIndent(wwNode{"name": "meshgate-" + s.Tunnel, "nodes": nodes}, "", "  ")
	if err != nil {
		return Plan{}, err
	}
	core, err := json.MarshalIndent(wwNode{"configs": []string{"nodes.json"}, "log": wwNode{"path": "log/"},
		"misc": wwNode{"workers": 0, "tcp-tune": false, "try-enabling-bbr": false, "splice": false, "ram-profile": map[bool]string{true: "server", false: "client"}[s.Iran()]}}, "", "  ")
	if err != nil {
		return Plan{}, err
	}
	return Plan{Files: map[string][]byte{"core.json": core, "nodes.json": nodesJSON}, Args: []string{"--config:core.json"}}, nil
}
