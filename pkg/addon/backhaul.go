package addon

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// Backhaul (AGPL-3.0) by Musixal, https://github.com/Musixal/Backhaul: a
// reverse tunnel, Kharej dials Iran. MeshGate runs the unmodified release
// files, pinned to the SHA-256 in upstream's checksums.txt, and offers only
// the transports of the public repository.
const backhaulVersion = "0.7.2"

// BackhaulMethods lists the transports in menu order. Each is the same binary
// with a different transport setting.
var BackhaulMethods = []string{
	"backhaul", "backhaul-tcpmux", "backhaul-udp", "backhaul-ws", "backhaul-wss", "backhaul-wsmux", "backhaul-wssmux",
}

type backhaulVariant struct {
	transport string
	title     string
	tls       bool // server needs a TLS certificate
	mux       bool // smux settings
	acceptUDP bool // UDP over TCP (server tcp transport only)
	proxy     bool // the server can send a PROXY v2 header
}

var backhaulVariants = map[string]backhaulVariant{
	"backhaul":        {transport: "tcp", title: "Backhaul TCP (reverse port forward, UDP over TCP)", acceptUDP: true, proxy: true},
	"backhaul-tcpmux": {transport: "tcpmux", title: "Backhaul TCPMux (muxed reverse TCP)", mux: true, proxy: true},
	"backhaul-udp":    {transport: "udp", title: "Backhaul UDP (reverse, UDP only)"},
	"backhaul-ws":     {transport: "ws", title: "Backhaul WebSocket (reverse)"},
	"backhaul-wss":    {transport: "wss", title: "Backhaul WebSocket over TLS (reverse)", tls: true},
	"backhaul-wsmux":  {transport: "wsmux", title: "Backhaul WebSocket + Mux (reverse)", mux: true, proxy: true},
	"backhaul-wssmux": {transport: "wssmux", title: "Backhaul WebSocket over TLS + Mux (reverse)", tls: true, mux: true, proxy: true},
}

func init() {
	assets := map[string]Asset{
		"linux/amd64": {URL: gh("Musixal/Backhaul", "v"+backhaulVersion, "backhaul_linux_amd64.tar.gz"),
			SHA256: "57bf95c2eabeddb1152d2e94ac42f4310883ce0fb909ee2a57bd53503b2dabbc", Member: "backhaul", Format: FormatTarGz},
		"linux/arm64": {URL: gh("Musixal/Backhaul", "v"+backhaulVersion, "backhaul_linux_arm64.tar.gz"),
			SHA256: "9a424c97ff16fc3f682e8314c418790d2b5bf3136e008edbb6cd402ea00999f6", Member: "backhaul", Format: FormatTarGz},
	}
	for _, name := range BackhaulMethods {
		Register(Spec{Name: name, Title: backhaulVariants[name].title, Version: backhaulVersion, License: "AGPL-3.0", Topology: Reverse,
			Assets: assets, Render: renderBackhaul(name)})
	}
}

// backhaulMaxTarget is the longest host:port the udp transport's client reads.
const backhaulMaxTarget = 47

func renderBackhaul(name string) func(Side) (Plan, error) {
	v := backhaulVariants[name]
	return func(s Side) (Plan, error) {
		if err := needForwards(s, "backhaul"); err != nil {
			return Plan{}, err
		}
		// The server binds the tunnel port itself; a forward on the same port
		// would collide at start.
		if err := forwardsOutside(s, "backhaul", s.Port, s.Port); err != nil {
			return Plan{}, err
		}
		// Backhaul splits host:port at the first colon.
		if strings.Contains(s.ForwardHost, ":") {
			return Plan{}, fmt.Errorf("backhaul cannot forward to the IPv6 address %s; use an IPv4 address or a name", s.ForwardHost)
		}
		var b strings.Builder
		files := map[string][]byte{}
		if s.Iran() {
			fmt.Fprintf(&b, "[server]\nbind_addr = \"0.0.0.0:%d\"\n", s.Port)
		} else {
			fmt.Fprintf(&b, "[client]\nremote_addr = \"%s:%d\"\nconnection_pool = 8\ndial_timeout = 10\nretry_interval = 3\n", s.RemoteIP, s.Port)
		}
		// Most transports send the token in clear text, so it is not the tunnel
		// secret itself.
		token := hex.EncodeToString(derive(s.Secret, "backhaul/token"))
		// skip_optz: without it Backhaul rewrites the host's sysctls at start.
		fmt.Fprintf(&b, "transport = %q\ntoken = %q\nnodelay = true\nkeepalive_period = 10\nskip_optz = true\nlog_level = \"warn\"\n", v.transport, token)
		if v.mux {
			b.WriteString("mux_version = 2\nmux_framesize = 32768\nmux_recievebuffer = 4194304\nmux_streambuffer = 2097152\n")
		}
		if s.Iran() {
			channel := 4096
			if strings.ToLower(strings.TrimSpace(s.Profile)) == "eco" {
				channel = 2048
			}
			fmt.Fprintf(&b, "heartbeat = 10\nchannel_size = %d\n", channel)
			if v.mux {
				b.WriteString("mux_con = 8\n")
			}
			if v.acceptUDP {
				b.WriteString("accept_udp = true\n")
			}
			if v.proxy {
				fmt.Fprintf(&b, "proxy_protocol = %t\n", s.RealClientIP)
			}
			if v.tls {
				c, err := pinnedCertECDSA(s.Secret, "backhaul")
				if err != nil {
					return Plan{}, err
				}
				files["cert.pem"] = c.CertPEM
				files["key.pem"] = c.KeyPEM
				b.WriteString("tls_cert = \"cert.pem\"\ntls_key = \"key.pem\"\n")
			}
			ports := make([]string, len(s.Forwards))
			for i, f := range s.Forwards {
				target := fmt.Sprintf("%s:%d", s.ForwardHost, f.Target)
				if v.transport == "udp" && len(target) > backhaulMaxTarget {
					return Plan{}, fmt.Errorf("the forward target %s is too long for backhaul-udp (%d characters at most)", target, backhaulMaxTarget)
				}
				// ":port", because Backhaul misreads a bare 1 or 65535.
				ports[i] = fmt.Sprintf("%q", fmt.Sprintf(":%d=%s", f.Listen, target))
			}
			fmt.Fprintf(&b, "ports = [%s]\n", strings.Join(ports, ", "))
		}
		files["backhaul.toml"] = []byte(b.String())
		return Plan{Files: files, Args: []string{"-c", "backhaul.toml"}}, nil
	}
}
