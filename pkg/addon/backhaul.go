package addon

import (
	_ "embed"
	"fmt"
	"strings"
)

// Backhaul premium (v2.0.0-hotfix8): the closed-source fork handed out by
// erfanadeli.ir. It is a Go reverse tunnel with many transports (tcp, tcpmux,
// ws/wss, mux, anytls, tun/ipx). MeshGate pins one amd64 build and carries it
// inside its own binary: no GitHub download, no hub mirror fetch.
//
// The upstream binary phones home on every start and closes every forwarded
// connection unless the checks succeed. Both lookups are removed in the
// pinned build, so no licence server, no hosts-file entry and no public-IP
// lookup is needed:
//   - AsrcnG6CYdT.JoMS5Tca (file offset 0x3f2040) returns the "VALID"
//     status string immediately instead of posting to the licence API;
//   - YKSIbF0ck.FTzmHPq (file offset 0x503a80) jumps to WXMtyeu (0x9038e0),
//     the local-interface IP lookup, instead of fetching api.ipify.org.
//
// Everything else in the binary is unchanged.
//
//go:embed assets/backhaul_premium.gz
var backhaulPremiumGz []byte

// BackhaulMethods lists the transport variants offered to MeshGate, in menu
// order. Each is the same binary with a different [transport] type; the
// transport-specific options (mux, TLS, UDP-over-TCP, SNI) come with it.
var BackhaulMethods = []string{
	"backhaul", "backhaul-tcpmux", "backhaul-ws", "backhaul-wss",
	"backhaul-wsmux", "backhaul-wssmux", "backhaul-anytls",
}

type backhaulVariant struct {
	transport string // [transport] type
	title     string
	tls       bool // server needs a TLS certificate
	anytls    bool // [tls] sni on both sides
	mux       bool // [mux] block
	acceptUDP bool // UDP over TCP (server tcp transport only)
	proxy     bool // proxy_protocol option is prompted for this transport
}

var backhaulVariants = map[string]backhaulVariant{
	"backhaul":        {transport: "tcp", title: "Backhaul TCP (reverse port forward, UDP over TCP)", acceptUDP: true, proxy: true},
	"backhaul-tcpmux": {transport: "tcpmux", title: "Backhaul TCPMux (muxed reverse TCP)", mux: true, proxy: true},
	"backhaul-ws":     {transport: "ws", title: "Backhaul WebSocket (reverse)"},
	"backhaul-wss":    {transport: "wss", title: "Backhaul WebSocket over TLS (reverse)", tls: true, proxy: true},
	"backhaul-wsmux":  {transport: "wsmux", title: "Backhaul WebSocket + Mux (reverse)", mux: true, proxy: true},
	"backhaul-wssmux": {transport: "wssmux", title: "Backhaul WebSocket over TLS + Mux (reverse)", tls: true, mux: true, proxy: true},
	"backhaul-anytls": {transport: "anytls", title: "Backhaul AnyTLS (TLS with SNI, reverse)", tls: true, anytls: true, proxy: true},
}

func init() {
	const version = "2.0.0-hotfix8"
	assets := map[string]Asset{
		// SHA-256 is of the gzip file embedded above; FormatGz decompresses it.
		"linux/amd64": {SHA256: "9ca8ce89611a6070d13c107bbde4facdc448d03bf6a25cba8dc788eb99545a18",
			Member: "backhaul_premium", Format: FormatGz, Embedded: backhaulPremiumGz},
	}
	for _, name := range BackhaulMethods {
		v := backhaulVariants[name]
		Register(Spec{Name: name, Title: v.title, Version: version, License: "Proprietary", Topology: Reverse,
			Assets: assets, Render: renderBackhaul(v.transport)})
	}
}

func renderBackhaul(transport string) func(Side) (Plan, error) {
	return func(s Side) (Plan, error) {
		if err := needForwards(s, "backhaul"); err != nil {
			return Plan{}, err
		}
		// The server binds the tunnel port itself; a forward on the same port
		// would collide at start.
		if err := forwardsOutside(s, "backhaul", s.Port, s.Port); err != nil {
			return Plan{}, err
		}
		v := backhaulVariant{transport: transport}
		for _, x := range backhaulVariants {
			if x.transport == transport {
				v = x
				break
			}
		}
		var b strings.Builder
		files := map[string][]byte{}
		if s.Iran() {
			fmt.Fprintf(&b, "[listener]\nbind_addr = \"0.0.0.0:%d\"\n\n", s.Port)
			fmt.Fprintf(&b, "[transport]\ntype = %q\nnodelay = true\nkeepalive_period = 40\nheartbeat_interval = 10\nheartbeat_timeout = 25\n", transport)
			if v.acceptUDP {
				b.WriteString("accept_udp = true\n")
			}
			if v.proxy {
				fmt.Fprintf(&b, "proxy_protocol = %t\n", s.RealClientIP)
			}
			if v.mux {
				b.WriteString("\n[mux]\nmux_version = 2\nmux_framesize = 32768\nmux_recievebuffer = 4194304\nmux_streambuffer = 2097152\nmux_concurrency = 8\n")
			}
			fmt.Fprintf(&b, "\n[security]\ntoken = %q\n", s.Secret)
			if v.tls {
				c, err := pinnedCertECDSA(s.Secret, "backhaul")
				if err != nil {
					return Plan{}, err
				}
				files["cert.pem"] = c.CertPEM
				files["key.pem"] = c.KeyPEM
				if v.anytls {
					fmt.Fprintf(&b, "\n[tls]\nsni = %q\ntls_cert = \"cert.pem\"\ntls_key = \"key.pem\"\n", anytlsSNI(s))
				} else {
					b.WriteString("\n[tls]\ntls_cert = \"cert.pem\"\ntls_key = \"key.pem\"\n")
				}
			}
			writeBackhaulTuning(&b, s.Profile)
			b.WriteString("\n[ports]\nmapping = [")
			for i, f := range s.Forwards {
				if i > 0 {
					b.WriteString(", ")
				}
				fmt.Fprintf(&b, "%q", fmt.Sprintf("%d=%s:%d", f.Listen, s.ForwardHost, f.Target))
			}
			b.WriteString("]\n")
		} else {
			fmt.Fprintf(&b, "[dialer]\nremote_addr = \"%s:%d\"\ndial_timeout = 10\nretry_interval = 3\n\n", s.RemoteIP, s.Port)
			fmt.Fprintf(&b, "[transport]\ntype = %q\nnodelay = true\nkeepalive_period = 40\nheartbeat_interval = 10\nheartbeat_timeout = 25\nconnection_pool = 8\n", transport)
			if v.mux {
				b.WriteString("\n[mux]\nmux_version = 2\nmux_framesize = 32768\nmux_recievebuffer = 4194304\nmux_streambuffer = 2097152\nmux_concurrency = 8\n")
			}
			fmt.Fprintf(&b, "\n[security]\ntoken = %q\n", s.Secret)
			if v.anytls {
				fmt.Fprintf(&b, "\n[tls]\nsni = %q\n", anytlsSNI(s))
			}
			writeBackhaulTuning(&b, s.Profile)
		}
		files["backhaul.toml"] = []byte(b.String())
		return Plan{Files: files, Args: []string{"-c", "backhaul.toml"}}, nil
	}
}

func anytlsSNI(s Side) string {
	if s.SNI != "" {
		return s.SNI
	}
	return "www.digikala.com"
}

// writeBackhaulTuning maps MeshGate's profile tier onto Backhaul's own tuning
// knobs. auto_tuning is always off: MeshGate owns the host's sysctls.
func writeBackhaulTuning(b *strings.Builder, profile string) {
	tuning, buffer, channel := "balanced", "balanced", 4096
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "eco":
		tuning, buffer, channel = "resource", "low_memory", 2048
	case "hyper":
		tuning, buffer = "fast", "balanced"
	}
	fmt.Fprintf(b, "\n[tuning]\nauto_tuning = false\ntuning_profile = %q\nworkers = 0\nchannel_size = %d\ntcp_mss = 0\nso_rcvbuf = 0\nso_sndbuf = 0\nbuffer_profile = %q\nread_timeout = 120\n", tuning, channel, buffer)
	b.WriteString("\n[logging]\nlog_level = \"warn\"\n")
}
