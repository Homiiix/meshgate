package addon

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
)

// Backhaul premium (v2.0.0-hotfix8): the closed-source fork handed out by
// erfanadeli.ir. It is a Go reverse tunnel with many transports (tcp, tcpmux,
// xtcpmux, ws/wss, wsmux/wssmux, xwsmux, anytls, tun with TCP or IPX
// encapsulation). MeshGate pins one amd64 build and carries it inside its own
// binary: no GitHub download, no hub mirror fetch.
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
// order. Each is the same binary with a different [transport] type (and
// [tun]/[ipx] block for the TUN modes).
var BackhaulMethods = []string{
	"backhaul", "backhaul-tcpmux", "backhaul-xtcpmux", "backhaul-ws", "backhaul-wss",
	"backhaul-wsmux", "backhaul-wssmux", "backhaul-xwsmux", "backhaul-anytls",
	"backhaul-tun",
	"backhaul-ipx-icmp", "backhaul-ipx-ipip", "backhaul-ipx-udp", "backhaul-ipx-tcp",
	"backhaul-ipx-gre", "backhaul-ipx-bip",
}

type backhaulVariant struct {
	transport  string // [transport] type
	title      string
	tls        bool   // server needs a TLS certificate
	anytls     bool   // [tls] sni on both sides
	mux        bool   // [mux] block
	acceptUDP  bool   // UDP over TCP (server tcp transport only)
	proxy      bool   // proxy_protocol option is prompted for this transport
	tun        bool   // TUN device; MeshGate relays the Kharej TUN IP to ForwardHost
	ipxProfile string // non-empty: TUN over IPX with this raw-packet profile
}

var backhaulVariants = map[string]backhaulVariant{
	"backhaul":          {transport: "tcp", title: "Backhaul TCP (reverse port forward, UDP over TCP)", acceptUDP: true, proxy: true},
	"backhaul-tcpmux":   {transport: "tcpmux", title: "Backhaul TCPMux (muxed reverse TCP)", mux: true, proxy: true},
	"backhaul-xtcpmux":  {transport: "xtcpmux", title: "Backhaul X-TCP Mux (reverse TCP)", mux: true, proxy: true},
	"backhaul-ws":       {transport: "ws", title: "Backhaul WebSocket (reverse)"},
	"backhaul-wss":      {transport: "wss", title: "Backhaul WebSocket over TLS (reverse)", tls: true, proxy: true},
	"backhaul-wsmux":    {transport: "wsmux", title: "Backhaul WebSocket + Mux (reverse)", mux: true, proxy: true},
	"backhaul-wssmux":   {transport: "wssmux", title: "Backhaul WebSocket over TLS + Mux (reverse)", tls: true, mux: true, proxy: true},
	"backhaul-xwsmux":   {transport: "xwsmux", title: "Backhaul X-WebSocket + Mux (reverse)", mux: true, proxy: true},
	"backhaul-anytls":   {transport: "anytls", title: "Backhaul AnyTLS (TLS with SNI, reverse)", tls: true, anytls: true, proxy: true},
	"backhaul-tun":      {transport: "tun", title: "Backhaul TUN (TCP encapsulation, reverse TUN)", tun: true},
	"backhaul-ipx-icmp": {transport: "tun", title: "Backhaul IPX (ICMP profile, reverse TUN)", tun: true, ipxProfile: "icmp"},
	"backhaul-ipx-ipip": {transport: "tun", title: "Backhaul IPX (IPIP profile, reverse TUN)", tun: true, ipxProfile: "ipip"},
	"backhaul-ipx-udp":  {transport: "tun", title: "Backhaul IPX (UDP profile, reverse TUN)", tun: true, ipxProfile: "udp"},
	"backhaul-ipx-tcp":  {transport: "tun", title: "Backhaul IPX (TCP profile, reverse TUN)", tun: true, ipxProfile: "tcp"},
	"backhaul-ipx-gre":  {transport: "tun", title: "Backhaul IPX (GRE profile, reverse TUN)", tun: true, ipxProfile: "gre"},
	"backhaul-ipx-bip":  {transport: "tun", title: "Backhaul IPX (BIP profile, reverse TUN)", tun: true, ipxProfile: "bip"},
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
			Assets: assets, Render: renderBackhaul(name)})
	}
}

func renderBackhaul(name string) func(Side) (Plan, error) {
	return func(s Side) (Plan, error) {
		v, ok := backhaulVariants[name]
		if !ok {
			return Plan{}, fmt.Errorf("unknown backhaul variant %q", name)
		}
		if err := needForwards(s, "backhaul"); err != nil {
			return Plan{}, err
		}
		// The server binds the tunnel port itself; a forward on the same port
		// would collide at start.
		if err := forwardsOutside(s, "backhaul", s.Port, s.Port); err != nil {
			return Plan{}, err
		}
		var b strings.Builder
		files := map[string][]byte{}
		if v.tun {
			renderBackhaulTun(&b, s, v)
		} else if s.Iran() {
			fmt.Fprintf(&b, "[listener]\nbind_addr = \"0.0.0.0:%d\"\n\n", s.Port)
			fmt.Fprintf(&b, "[transport]\ntype = %q\nnodelay = true\nkeepalive_period = 40\nheartbeat_interval = 10\nheartbeat_timeout = 25\n", v.transport)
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
			fmt.Fprintf(&b, "[transport]\ntype = %q\nnodelay = true\nkeepalive_period = 40\nheartbeat_interval = 10\nheartbeat_timeout = 25\nconnection_pool = 8\n", v.transport)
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
		return Plan{Files: files, Args: []string{"-c", "backhaul.toml"}, TunRelay: v.tun}, nil
	}
}

func backhaulTuningProfile(profile string) string {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "eco":
		return "resource"
	case "hyper":
		return "fast"
	}
	return "balanced"
}

func backhaulTunName(tunnel string) string {
	h := sha256.Sum256([]byte("meshgate/backhaul-tun|" + tunnel))
	return "mg" + hex.EncodeToString(h[:4])
}

func backhaulTunAddrs(s Side) (local, remote string) {
	local, remote = s.TunLocal4, s.TunRemote4
	if net.ParseIP(local) == nil || net.ParseIP(remote) == nil {
		local, remote = "10.77.250.1", "10.77.250.2"
		if s.Role == "kharej" {
			local, remote = remote, local
		}
	}
	return local + "/24", remote + "/24"
}

func backhaulPSK(secret string) string {
	sum := sha256.Sum256([]byte("meshgate/backhaul-ipx|" + secret))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// localInterface finds the interface owning ip; IPX raw sockets bind to it.
func localInterface(ip string) string {
	target := net.ParseIP(ip)
	if target == nil {
		return "eth0"
	}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, ifc := range ifaces {
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				var got net.IP
				switch x := a.(type) {
				case *net.IPNet:
					got = x.IP
				case *net.IPAddr:
					got = x.IP
				}
				if got != nil && got.Equal(target) {
					return ifc.Name
				}
			}
		}
	}
	return "eth0"
}

func writeBackhaulTunTuning(b *strings.Builder, profile string, ipx bool) {
	fmt.Fprintf(b, "\n[tuning]\nauto_tuning = false\ntuning_profile = %q\nworkers = 0\nchannel_size = 10000\n", backhaulTuningProfile(profile))
	if ipx {
		b.WriteString("batch_size = 2048\nso_sndbuf = 0\n")
	} else {
		b.WriteString("tcp_mss = 0\nso_rcvbuf = 0\nso_sndbuf = 0\n")
	}
	b.WriteString("\n[logging]\nlog_level = \"warn\"\n")
}

func renderBackhaulTun(b *strings.Builder, s Side, v backhaulVariant) {
	ipx := v.ipxProfile != ""
	local, remote := backhaulTunAddrs(s)
	name := backhaulTunName(s.Tunnel)
	if !ipx {
		if s.Iran() {
			fmt.Fprintf(b, "[listener]\nbind_addr = \"0.0.0.0:%d\"\n\n", s.Port)
		} else {
			fmt.Fprintf(b, "[dialer]\nremote_addr = \"%s:%d\"\ndial_timeout = 10\nretry_interval = 3\n\n", s.RemoteIP, s.Port)
		}
	}
	b.WriteString("[transport]\ntype = \"tun\"\n")
	if !ipx {
		b.WriteString("nodelay = true\nkeepalive_period = 40\n")
	}
	b.WriteString("heartbeat_interval = 10\nheartbeat_timeout = 25\n\n")
	encap, mtu := "tcp", 1500
	if ipx {
		encap, mtu = "ipx", 1320
	}
	fmt.Fprintf(b, "[tun]\nencapsulation = %q\nname = %q\nlocal_addr = %q\nremote_addr = %q\nhealth_port = 1234\nmtu = %d\n\n",
		encap, name, local, remote, mtu)
	if ipx {
		mode := "client"
		if s.Iran() {
			mode = "server"
		}
		fmt.Fprintf(b, "[ipx]\nmode = %q\nprofile = %q\nlisten_ip = %q\ndst_ip = %q\ninterface = %q\n",
			mode, v.ipxProfile, s.LocalIP, s.RemoteIP, localInterface(s.LocalIP))
		if v.ipxProfile == "icmp" {
			b.WriteString("icmp_type = 0\nicmp_code = 0\n")
		}
		b.WriteString("\n[security]\nenable_encryption = true\nalgorithm = \"aes-256-gcm\"\n")
		fmt.Fprintf(b, "psk = %q\nkdf_iterations = 100000\n", backhaulPSK(s.Secret))
		writeBackhaulTunTuning(b, s.Profile, true)
	} else {
		fmt.Fprintf(b, "[security]\ntoken = %q\n", s.Secret)
		writeBackhaulTunTuning(b, s.Profile, false)
	}
	if s.Iran() {
		b.WriteString("\n[ports]\nforwarder = \"backhaul\"\nmapping = [")
		for i, f := range s.Forwards {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(b, "%q", fmt.Sprintf("%d=%d", f.Listen, f.Target))
		}
		b.WriteString("]\n")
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
	buffer, channel := "balanced", 4096
	if strings.ToLower(strings.TrimSpace(profile)) == "eco" {
		buffer, channel = "low_memory", 2048
	}
	fmt.Fprintf(b, "\n[tuning]\nauto_tuning = false\ntuning_profile = %q\nworkers = 0\nchannel_size = %d\ntcp_mss = 0\nso_rcvbuf = 0\nso_sndbuf = 0\nbuffer_profile = %q\nread_timeout = 120\n",
		backhaulTuningProfile(profile), channel, buffer)
	b.WriteString("\n[logging]\nlog_level = \"warn\"\n")
}
