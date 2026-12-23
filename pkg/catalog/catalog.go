// Package catalog holds the list of supported tunnel methods, the tunnel
// configuration model, the persisted state file and the ctunnel:// setup links.
package catalog

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"meshgate/pkg/atomicfile"
	"meshgate/pkg/version"
)

type Family string

const (
	FamilyKernelL3 Family = "L3-Direct"
	FamilyKernelL2 Family = "L2-Direct"
	FamilyUDPCrypt Family = "UDP-Crypt"
	// FamilyStealth are encrypted layer-3 tunnels like UDP-Crypt whose packets
	// do not travel as plain UDP: hand-built TCP segments (faketcp), ICMP echo
	// (icmp), TLS-shaped multi-stream TCP (stealth-tcp), or WebSocket (stealth-ws).
	FamilyStealth Family = "Stealth"
	// FamilyReverseL4 tunnels forward ports, not packets: Kharej dials Iran and
	// each user connection rides its own stream (pkg/l4). No tunnel interface.
	FamilyReverseL4 Family = "Reverse-L4"
	// FamilyGaming are low-latency, QoS-marked transports tuned for competitive
	// online gaming (ultra-low ping UDP, 0-RTT XOR-FEC, redundant dual-send UDP,
	// encrypted anti-DPI DTLS 1.3, and fast NoDelay L4 KCP), available in both
	// Direct and Reverse modes.
	FamilyGaming Family = "Gaming"
	// FamilyAddon tunnels are third-party tools (frp, rathole, hysteria2, …)
	// run by meshgate-engine from a pinned, checksum-verified release
	// (pkg/addon). They forward ports like Reverse-L4: no tunnel interface.
	FamilyAddon Family = "Add-on"
)

// Performance profile tiers supported on every tunnel.
const (
	ProfileAuto  = "auto"  // Adaptive: ECO when idle, auto-boosts to TURBO/HYPER under traffic load on both servers
	ProfileEco   = "eco"   // Lowest CPU/RAM footprint · standard speed (default for existing tunnels)
	ProfileTurbo = "turbo" // Balanced resources · high speed (auto-enables 8-stream BBR carrier on Direct core L3)
	ProfileHyper = "hyper" // Max resources · ultra speed (16-stream BBR carrier, max pools/buffers, SO_BUSY_POLL)
)

// NormalizeProfile parses a user-supplied performance profile name.
// Empty string maps to ProfileEco for backward compatibility.
func NormalizeProfile(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "eco", "standard", "std", "low":
		return ProfileEco, true
	case "auto", "adaptive", "smart", "dynamic":
		return ProfileAuto, true
	case "turbo", "fast", "balanced", "high":
		return ProfileTurbo, true
	case "hyper", "ultra", "max", "extreme":
		return ProfileHyper, true
	default:
		return "", false
	}
}

// EffectiveProfile returns the active performance profile for tc, defaulting
// legacy tunnels without an explicit Profile to ProfileEco (or ProfileTurbo
// when they were previously created as a Direct TCP Carrier turbo+ tunnel).
func EffectiveProfile(tc TunnelConfig) string {
	if strings.TrimSpace(tc.Profile) != "" {
		if p, ok := NormalizeProfile(tc.Profile); ok {
			return p
		}
	}
	if tc.Carrier && !tc.Reverse {
		return ProfileTurbo
	}
	return ProfileEco
}

// ProfileLabel returns the uppercase display tag for a profile.
func ProfileLabel(profile string) string {
	switch p, _ := NormalizeProfile(profile); p {
	case ProfileAuto:
		return "AUTO"
	case ProfileTurbo:
		return "TURBO"
	case ProfileHyper:
		return "HYPER"
	default:
		return "ECO"
	}
}

// ResolvedProfile returns the concrete runtime tier (eco, turbo, or hyper)
// for a tunnel configured with configuredProfile and live auto tier liveTier.
func ResolvedProfile(configuredProfile, liveTier string) string {
	p, _ := NormalizeProfile(configuredProfile)
	if p != ProfileAuto {
		return p
	}
	lt, ok := NormalizeProfile(liveTier)
	if !ok || lt == ProfileAuto {
		return ProfileEco
	}
	return lt
}

// DisplayProfile formats a tunnel's profile for CLI, Web Panel, and Bot UI.
// When configured as AUTO, it includes the live runtime tier (e.g. "AUTO -> TURBO").
func DisplayProfile(configuredProfile, liveTier string) string {
	p, _ := NormalizeProfile(configuredProfile)
	if p == ProfileAuto {
		return "AUTO → " + ProfileLabel(ResolvedProfile(p, liveTier))
	}
	return ProfileLabel(p)
}

type MethodSpec struct {
	ID            int
	Name          string
	Title         string
	Summary       string // concise use-case guidance shown in CLI, Web Panel, and Bot
	Family        Family
	Overhead      int  // bytes added on top of the inner packet (IPv4 underlay)
	SupportsFOU   bool // optional UDP (FOU) wrapping with a port
	SupportsFRP   bool // supports Reverse frp+ TCP carrier and Direct TURBO/HYPER TCP carrier
	NeedsPort     bool // always uses a UDP or TCP port
	SupportsLanes bool // parallel ECMP lanes
	IPv6Underlay  bool // LOCAL_IP / REMOTE_IP must be IPv6
	Userspace     bool // carried by meshgate-engine instead of a kernel driver
	MikroTik      bool // RouterOS commands can be generated for the peer
	Legacy        bool // deprecated for new tunnels; existing tunnels remain manageable
	TakesSNI      bool // the SNI field is meaningful (kept by Normalize, shown in UIs)
	UDPOnly       bool // carries only UDP forwards (tests must not probe TCP)
}

const MethodQUICDatagram = "quic-datagram"

const (
	FECFixed    = "fixed"
	FECAdaptive = "adaptive"
)

var Methods = []MethodSpec{
	{ID: 1, Name: "6to4", Title: "6to4 (SIT carrier + IPIP6 inside)", Summary: "IPv6-in-IPv4 carrier with IPv4 inside. Supports raw Direct (MikroTik-ready), TURBO/HYPER BBR TCP carrier, and Reverse frp+.", Family: FamilyKernelL3, Overhead: 60, SupportsFOU: true, SupportsFRP: true, MikroTik: true},
	{ID: 2, Name: "6to4-gre", Title: "6to4-GRE (SIT carrier + IP6GRE inside)", Family: FamilyKernelL3, Overhead: 64, SupportsFOU: true},
	{ID: 3, Name: "sit", Title: "SIT (IPv6-in-IPv4, proto 41, IPv6 inside only)", Family: FamilyKernelL3, Overhead: 20, SupportsFOU: true},
	{ID: 4, Name: "ipip", Title: "IPIP (IPv4-in-IPv4, proto 4)", Summary: "Minimal 20B overhead kernel IPv4 tunnel. Supports raw Direct (MikroTik-ready), TURBO/HYPER BBR TCP carrier, and Reverse frp+.", Family: FamilyKernelL3, Overhead: 20, SupportsFOU: true, SupportsFRP: true, MikroTik: true},
	{ID: 5, Name: "gre", Title: "GRE (proto 47)", Summary: "Classic kernel GRE with optional FOU and ECMP lanes. Supports raw Direct (MikroTik-ready), TURBO/HYPER BBR TCP carrier, and Reverse frp+.", Family: FamilyKernelL3, Overhead: 24, SupportsFOU: true, SupportsFRP: true, SupportsLanes: true, MikroTik: true},
	{ID: 6, Name: "ip6gre", Title: "IP6GRE (GRE over IPv6)", Summary: "Native GRE over IPv6 underlay when IPv4 paths are congested or throttled. Direct mode only.", Family: FamilyKernelL3, Overhead: 44, SupportsLanes: true, IPv6Underlay: true},
	{ID: 7, Name: "ipip6", Title: "IPIP6 (IPv4 over IPv6)", Family: FamilyKernelL3, Overhead: 40, IPv6Underlay: true},
	{ID: 8, Name: "ip6ip6", Title: "IP6IP6 (IPv6 over IPv6, IPv6 inside only)", Family: FamilyKernelL3, Overhead: 40, IPv6Underlay: true},
	{ID: 9, Name: "wireguard", Title: "WireGuard (kernel, ChaCha20-Poly1305)", Family: FamilyKernelL3, Overhead: 60, NeedsPort: true, MikroTik: true},
	{ID: 10, Name: "xfrm-ipsec", Title: "GRE + kernel IPsec ESP (AES-GCM-256)", Family: FamilyKernelL3, Overhead: 62},
	{ID: 55, Name: "vti", Title: "VTI (routed IPsec ESP tunnel, AES-GCM)", Summary: "Kernel IPsec tunnel mode on a routed interface: everything inside is encrypted by the kernel, no userspace.", Family: FamilyKernelL3, Overhead: 60},
	{ID: 56, Name: "vti6", Title: "VTI6 (routed IPsec ESP over IPv6)", Family: FamilyKernelL3, Overhead: 80, IPv6Underlay: true},
	{ID: 11, Name: "fou-gre", Title: "FOU-GRE (GRE inside UDP)", Family: FamilyKernelL3, Overhead: 32, NeedsPort: true},
	{ID: 12, Name: "gue-ipip", Title: "GUE-IPIP (IPIP inside GUE/UDP)", Family: FamilyKernelL3, Overhead: 32, NeedsPort: true},
	{ID: 13, Name: "ecmp-lanes", Title: "ECMP-Lanes (2-8 parallel keyed GRE)", Family: FamilyKernelL3, Overhead: 28, SupportsLanes: true},
	{ID: 41, Name: "bareudp", Title: "BareUDP (IPv4 straight inside UDP, kernel 5.7+)", Family: FamilyKernelL3, Overhead: 28, NeedsPort: true},
	{ID: 44, Name: "xgre", Title: "xGRE (eXtended multi-lane keyed GRE, ignore-df, FOU-ready)", Summary: "High-throughput multi-lane keyed GRE with ignore-df. Supports raw Direct (MikroTik-ready), TURBO/HYPER BBR TCP carrier, and Reverse frp+.", Family: FamilyKernelL3, Overhead: 28, SupportsFOU: true, SupportsFRP: true, SupportsLanes: true, MikroTik: true},
	{ID: 45, Name: "xgre-ip", Title: "xGRE-IP (IPIP inside multi-lane keyed xGRE carrier)", Summary: "Double-encapsulated IPIP over multi-lane xGRE carrier. Supports raw Direct, TURBO/HYPER BBR TCP carrier, and Reverse frp+.", Family: FamilyKernelL3, Overhead: 48, SupportsFOU: true, SupportsFRP: true, SupportsLanes: true},

	{ID: 14, Name: "eoip", Title: "EoIP (MikroTik-compatible, raw GRE)", Summary: "MikroTik RouterOS Layer-2 bridge over raw GRE (Direct mode).", Family: FamilyKernelL2, Overhead: 42, Userspace: true, MikroTik: true},
	{ID: 15, Name: "gretap", Title: "GRETAP (Ethernet over GRE)", Family: FamilyKernelL2, Overhead: 38, SupportsFOU: true},
	{ID: 16, Name: "ip6gretap", Title: "IP6GRETAP (Ethernet over IPv6 GRE)", Family: FamilyKernelL2, Overhead: 58, IPv6Underlay: true},
	{ID: 17, Name: "vxlan", Title: "VXLAN (Ethernet over UDP)", Summary: "MikroTik-compatible Layer-2 Ethernet over UDP (Direct mode).", Family: FamilyKernelL2, Overhead: 50, NeedsPort: true, MikroTik: true},
	{ID: 18, Name: "geneve", Title: "GENEVE (Ethernet over UDP)", Family: FamilyKernelL2, Overhead: 50, NeedsPort: true},
	{ID: 53, Name: "erspan", Title: "ERSPAN (Ethernet over GRE with session id)", Family: FamilyKernelL2, Overhead: 50},
	{ID: 54, Name: "ip6erspan", Title: "IP6ERSPAN (ERSPAN over IPv6)", Family: FamilyKernelL2, Overhead: 70, IPv6Underlay: true},
	{ID: 57, Name: "vxlan6", Title: "VXLAN over IPv6 (Ethernet over UDP/IPv6)", Family: FamilyKernelL2, Overhead: 70, NeedsPort: true, IPv6Underlay: true},
	{ID: 58, Name: "geneve6", Title: "GENEVE over IPv6 (Ethernet over UDP/IPv6)", Family: FamilyKernelL2, Overhead: 70, NeedsPort: true, IPv6Underlay: true},
	{ID: 19, Name: "l2tpv3", Title: "L2TPv3 static pseudowire (IP 115 or UDP)", Family: FamilyKernelL2, Overhead: 50, SupportsFOU: true},
	{ID: 20, Name: "etherip", Title: "EtherIP (RFC 3378, proto 97)", Family: FamilyKernelL2, Overhead: 36, Userspace: true},

	{ID: 22, Name: "quic-v1", Title: "QUIC short-header framing + AES-256-GCM", Family: FamilyUDPCrypt, Overhead: 64, NeedsPort: true, Userspace: true},
	{ID: 23, Name: "srtp-direct", Title: "RTP media framing + AES-256-GCM", Family: FamilyUDPCrypt, Overhead: 65, NeedsPort: true, Userspace: true},
	{ID: 24, Name: "wg-stealth", Title: "Random-magic header + junk burst + AES-256-GCM", Summary: "DPI-evasive encrypted UDP with per-key rotating header mask and startup junk burst.", Family: FamilyUDPCrypt, Overhead: 61, NeedsPort: true, Userspace: true},
	{ID: 25, Name: "rudp-fec", Title: "XOR-FEC 2+1 parity + AES-256-GCM (lossy links)", Summary: "Encrypted UDP with 0-RTT 2+1 XOR parity recovery for heavy packet-loss paths.", Family: FamilyUDPCrypt, Overhead: 65, NeedsPort: true, Userspace: true},
	{ID: 26, Name: "dnscrypt-udp", Title: "DNS response framing + AES-256-GCM", Family: FamilyUDPCrypt, Overhead: 65, NeedsPort: true, Userspace: true},
	{ID: 27, Name: "ntp-direct", Title: "NTPv4 framing + AES-256-GCM", Family: FamilyUDPCrypt, Overhead: 61, NeedsPort: true, Userspace: true},
	{ID: 28, Name: "openvpn-dco", Title: "OpenVPN P_DATA_V2 framing + AES-256-GCM", Family: FamilyUDPCrypt, Overhead: 61, NeedsPort: true, Userspace: true},
	{ID: 36, Name: "stun-turn", Title: "TURN ChannelData framing (WebRTC calls) + AES-256-GCM", Family: FamilyUDPCrypt, Overhead: 57, NeedsPort: true, Userspace: true},
	{ID: 39, Name: "gtp-u", Title: "GTP-U G-PDU framing (mobile core) + AES-256-GCM", Family: FamilyUDPCrypt, Overhead: 61, NeedsPort: true, Userspace: true},
	{ID: 40, Name: "esp-udp", Title: "IPsec ESP-in-UDP framing (NAT-T) + AES-256-GCM", Family: FamilyUDPCrypt, Overhead: 61, NeedsPort: true, Userspace: true},

	{ID: 37, Name: "faketcp", Title: "Hand-built TCP segments with TLS records + AES-256-GCM", Summary: "Bypasses UDP blocks using stateless hand-built TCP segments carrying TLS records.", Family: FamilyStealth, Overhead: 82, NeedsPort: true, Userspace: true},
	{ID: 38, Name: "icmp", Title: "ICMP echo (ping) + AES-256-GCM", Summary: "Emergency stealth tunnel inside ICMP ping packets when TCP and UDP are blocked.", Family: FamilyStealth, Overhead: 53, Userspace: true},
	{ID: 50, Name: "stealth-tcp", Title: "Stealth TCP (TLS 1.3 record framing + AES-256-GCM · Multi-Stream L3)", Summary: "Encrypted multi-stream L3 TUN tunnel shaped like TLS 1.3 ApplicationData over BBR TCP. Works in Direct and Reverse modes.", Family: FamilyStealth, Overhead: 61, NeedsPort: true, Userspace: true},
	{ID: 51, Name: "stealth-ws", Title: "Stealth WebSocket (Encrypted WS + AES-256-GCM · Multi-Stream L3)", Summary: "Encrypted multi-stream L3 TUN tunnel over WebSocket with secret path and optional Host/SNI. Works in Direct and Reverse modes.", Family: FamilyStealth, Overhead: 72, NeedsPort: true, Userspace: true},

	{ID: 29, Name: "tcp", Title: "TCP (a pooled connection per user connection)", Family: FamilyReverseL4, NeedsPort: true, Userspace: true},
	{ID: 30, Name: "tcpmux", Title: "TCP + MUX (streams over a few connections)", Family: FamilyReverseL4, NeedsPort: true, Userspace: true},
	{ID: 31, Name: "pck", Title: "TCP + PCK (KCP in hand-built TCP segments, raw socket)", Family: FamilyReverseL4, NeedsPort: true, Userspace: true},
	{ID: 32, Name: "ws", Title: "WebSocket", Family: FamilyReverseL4, NeedsPort: true, Userspace: true},
	{ID: 33, Name: "wsmux", Title: "WebSocket + MUX", Family: FamilyReverseL4, NeedsPort: true, Userspace: true},
	{ID: 34, Name: "wss", Title: "WebSocket in TLS", Family: FamilyReverseL4, NeedsPort: true, Userspace: true},
	{ID: 35, Name: "wssmux", Title: "WebSocket in TLS + MUX", Family: FamilyReverseL4, NeedsPort: true, Userspace: true},
	{ID: 42, Name: "udp", Title: "UDP (a KCP session per user connection, AES)", Family: FamilyReverseL4, NeedsPort: true, Userspace: true},
	{ID: 43, Name: "udpmux", Title: "UDP + MUX (streams over a few KCP sessions, AES)", Family: FamilyReverseL4, NeedsPort: true, Userspace: true},
	{ID: 52, Name: MethodQUICDatagram, Title: "QUIC DATAGRAM (UDP over QUIC)", Summary: "TCP streams and unreliable UDP datagrams share a QUIC connection secured by pinned TLS 1.3.", Family: FamilyReverseL4, NeedsPort: true, Userspace: true},

	{ID: 46, Name: "game-udp", Title: "Gaming UDP (Ultra-Low Ping · 4B header, DSCP EF, zero-batch)", Summary: "Best for lowest possible ping & jitter on clean links (FPS / competitive). Immediate UDP flush, DSCP EF QoS, no head-of-line blocking.", Family: FamilyGaming, Overhead: 57, NeedsPort: true, Userspace: true},
	{ID: 47, Name: "game-fec", Title: "Gaming FEC (Packet-Loss Shield · 2+1 XOR-FEC + DSCP EF)", Summary: "Best for unstable or lossy links (2-15% packet loss). Recovers dropped packets in 0-RTT without retransmission ping spikes.", Family: FamilyGaming, Overhead: 65, NeedsPort: true, Userspace: true},
	{ID: 48, Name: "game-dup", Title: "Gaming Dual-Send (Zero-Spike Redundant UDP + Dedup)", Summary: "Best for severe bursty packet loss. Duplicates small game packets (<=300B) and delivers the first arriving copy with zero FEC grouping wait.", Family: FamilyGaming, Overhead: 59, NeedsPort: true, Userspace: true},
	{ID: 49, Name: "game-kcp", Title: "Gaming Fast-KCP L4 (NoDelay Port-Forward · No TUN)", Summary: "Best for Direct/Reverse game port forwarding without TUN interfaces on lossy paths. Tuned NoDelay KCP + fast UDP forwarding + DSCP EF.", Family: FamilyGaming, NeedsPort: true, Userspace: true},

	// Add-ons: popular third-party tunnels, pinned by SHA-256 (pkg/addon).
	{ID: 100, Name: "frp", Title: "frp (fast reverse proxy, TLS + token)", Summary: "Kharej dials Iran over TLS; Iran opens the forwarded TCP and UDP ports. Widely used, very stable.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 101, Name: "rathole", Title: "rathole (Rust reverse tunnel, Noise-encrypted)", Summary: "Kharej dials Iran; very low CPU and memory. Encrypted with Noise keys derived from the tunnel secret.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 102, Name: "chisel", Title: "chisel (SSH over WebSocket, reverse)", Summary: "Kharej dials Iran over WebSocket carrying SSH; looks like web traffic, host key pinned.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 103, Name: "gost", Title: "gost v3 (relay over TLS, reverse)", Summary: "Kharej dials Iran over TLS with a pinned certificate; TCP and UDP.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 104, Name: "hysteria2", Title: "Hysteria 2 (QUIC with Brutal congestion control)", Summary: "Iran dials Kharej over QUIC/UDP; fastest on lossy long-distance links. Needs UDP from Iran to Kharej.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 105, Name: "backpack", Title: "BackPack TCP + Stealth (Noise, no fingerprint)", Summary: "Kharej dials Iran; Noise-encrypted TCP that looks like random bytes. Best default under heavy filtering.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 106, Name: "backpack-kcp", Title: "BackPack UDP + KCP + FEC", Summary: "Kharej dials Iran over UDP; forward error correction repairs loss instantly. For lossy routes and gaming.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 107, Name: "backpack-pck", Title: "BackPack TCP + PCK (no kernel TCP stack)", Summary: "Hand-built TCP segments that bypass conntrack and netfilter. For links where plain TCP connects then stalls.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 108, Name: "backpack-wss", Title: "BackPack WSS Mux (WebSocket over TLS)", Summary: "Looks like HTTPS WebSocket traffic; works where only web ports pass, CDN-capable.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 109, Name: "backpack-icmp", Title: "BackPack xDi (tunnel inside ICMP ping)", Summary: "Last resort when TCP and UDP are filtered but ping is not. Slow.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 110, Name: "xray", Title: "Xray VLESS + Vision + TLS (reverse)", Summary: "Kharej dials Iran with VLESS/XTLS-Vision over TLS 1.3, certificate pinned. The classic Iran setup; TCP and UDP.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 111, Name: "xray-reality", Title: "Xray VLESS + Vision + REALITY (reverse)", Summary: "Like xray, but the handshake impersonates a real website (set SNI to a TLS 1.3 site reachable from Iran). Hardest to fingerprint.", Family: FamilyAddon, NeedsPort: true, Userspace: true, TakesSNI: true},
	{ID: 112, Name: "pingtunnel", Title: "pingtunnel (TCP/UDP inside ICMP ping)", Summary: "Iran sends ICMP echo to Kharej; for links where TCP and UDP are blocked but ping works. Encrypted, slow-ish.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 113, Name: "paqet", Title: "paqet (KCP over raw crafted TCP packets)", Summary: "Iran dials Kharej; looks like TCP but bypasses both kernels' TCP stacks and conntrack. For links that throttle or reset real TCP. Give it a dedicated port (it disables conntrack and RSTs on that port host-wide). Upstream is alpha.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 114, Name: "udp2raw", Title: "udp2raw (UDP inside fake TCP)", Summary: "Iran dials Kharej; UDP only. Wraps WireGuard/OpenVPN/game UDP in fake TCP for links that throttle or drop UDP. Uses dedicated ports from the tunnel port up (conntrack and RSTs disabled on them host-wide).", Family: FamilyAddon, NeedsPort: true, Userspace: true, UDPOnly: true},
	{ID: 115, Name: "waterwall", Title: "WaterWall reverse (encrypted, pooled links)", Summary: "Kharej keeps a pool of pre-opened ChaCha20-encrypted TCP links to Iran; very low latency for new connections. Uses 2 ports per forward from the tunnel port up (TCP, and UDP wrapped in TCP).", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 116, Name: "backhaul", Title: "Backhaul TCP (reverse port forward, UDP over TCP)", Summary: "Kharej dials Iran; Backhaul premium TCP transport with UDP-over-TCP so each forwarded port carries TCP and UDP. Token auth only: traffic is not encrypted.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 117, Name: "backhaul-tcpmux", Title: "Backhaul TCPMux (muxed reverse TCP)", Summary: "Backhaul TCPMux: multiplexed TCP reverse tunnel (smux v2). TCP forwards only; token auth, not encrypted.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 118, Name: "backhaul-ws", Title: "Backhaul WebSocket (reverse)", Summary: "Backhaul over WebSocket: looks like WebSocket traffic; TCP forwards only; token auth, not encrypted.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 119, Name: "backhaul-wss", Title: "Backhaul WebSocket over TLS (reverse)", Summary: "Backhaul over WebSocket + TLS: TLS-encrypted with a MeshGate-generated certificate; TCP forwards only.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 120, Name: "backhaul-wsmux", Title: "Backhaul WebSocket + Mux (reverse)", Summary: "Backhaul WebSocket with smux multiplexing; TCP forwards only; token auth, not encrypted.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 121, Name: "backhaul-wssmux", Title: "Backhaul WebSocket over TLS + Mux (reverse)", Summary: "Backhaul WebSocket over TLS with smux multiplexing: encrypted and looks like HTTPS; TCP forwards only.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 122, Name: "backhaul-anytls", Title: "Backhaul AnyTLS (TLS with SNI, reverse)", Summary: "Backhaul AnyTLS: TLS tunnel that mimics a real site via SNI (set SNI, default www.digikala.com); encrypted; TCP forwards only.", Family: FamilyAddon, NeedsPort: true, Userspace: true, TakesSNI: true},
	{ID: 123, Name: "backhaul-xtcpmux", Title: "Backhaul X-TCP Mux (reverse TCP)", Summary: "Backhaul X-TCP Mux: alternate multiplexed TCP transport (smux v2). TCP forwards only; token auth, not encrypted.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 124, Name: "backhaul-xwsmux", Title: "Backhaul X-WebSocket + Mux (reverse)", Summary: "Backhaul X-WebSocket with smux multiplexing: alternate WebSocket transport; TCP forwards only; token auth, not encrypted.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 125, Name: "backhaul-tun", Title: "Backhaul TUN (TCP encapsulation, reverse TUN)", Summary: "Backhaul TUN: creates a TUN device on both servers and carries TCP-encapsulated IP packets; MeshGate relays the Kharej TUN address to the forwarded service. TCP forwards only; token auth, not encrypted.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 126, Name: "backhaul-ipx-icmp", Title: "Backhaul IPX over ICMP (reverse TUN, encrypted)", Summary: "Backhaul IPX with the ICMP raw-packet profile: TUN over raw ICMP, encrypted with a MeshGate-derived PSK (AES-256-GCM). Uses AF_PACKET raw sockets and drops RSTs for the peer while running; TCP forwards only; extra memory use.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 127, Name: "backhaul-ipx-ipip", Title: "Backhaul IPX over IPIP (reverse TUN, encrypted)", Summary: "Backhaul IPX with the IPIP raw-packet profile (IP protocol 4): TUN over raw IP-in-IP, encrypted with a MeshGate-derived PSK (AES-256-GCM). Uses AF_PACKET raw sockets and drops RSTs for the peer while running; TCP forwards only; extra memory use.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 128, Name: "backhaul-ipx-udp", Title: "Backhaul IPX over UDP (reverse TUN, encrypted)", Summary: "Backhaul IPX with the UDP raw-packet profile: TUN over raw UDP, encrypted with a MeshGate-derived PSK (AES-256-GCM). Uses AF_PACKET raw sockets and drops RSTs for the peer while running; TCP forwards only; extra memory use.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 129, Name: "backhaul-ipx-tcp", Title: "Backhaul IPX over TCP (reverse TUN, encrypted)", Summary: "Backhaul IPX with the TCP raw-packet profile: TUN over raw TCP, encrypted with a MeshGate-derived PSK (AES-256-GCM). Uses AF_PACKET raw sockets and drops RSTs for the peer while running; TCP forwards only; extra memory use.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 130, Name: "backhaul-ipx-gre", Title: "Backhaul IPX over GRE (reverse TUN, encrypted)", Summary: "Backhaul IPX with the GRE raw-packet profile: TUN over raw GRE, encrypted with a MeshGate-derived PSK (AES-256-GCM). Uses AF_PACKET raw sockets and drops RSTs for the peer while running; TCP forwards only; extra memory use.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 131, Name: "backhaul-ipx-bip", Title: "Backhaul IPX over BIP (reverse TUN, encrypted)", Summary: "Backhaul IPX with the BIP raw-packet profile: TUN over raw BIP, encrypted with a MeshGate-derived PSK (AES-256-GCM). Uses AF_PACKET raw sockets and drops RSTs for the peer while running; TCP forwards only; extra memory use.", Family: FamilyAddon, NeedsPort: true, Userspace: true},
	{ID: 21, Name: "game-dtls", Title: "Gaming DTLS 1.3 (Encrypted Stealth UDP · Anti-DPI Low-Jitter)", Summary: "Best when plain game UDP is throttled by DPI. Real DTLS 1.3 ciphertext framing + AES-256-GCM + DSCP EF QoS with zero batching.", Family: FamilyGaming, Overhead: 66, NeedsPort: true, Userspace: true},
}

// L4 reports whether m is a layer-4 port-forwarding transport (no tunnel
// interface or tunnel IP; forwarded ports served by the engine itself).
func (m MethodSpec) L4() bool {
	return m.Family == FamilyReverseL4 || m.Family == FamilyAddon || m.Name == "game-kcp"
}

// Addon reports whether m is run by a third-party tool (pkg/addon).
func (m MethodSpec) Addon() bool { return m.Family == FamilyAddon }

// StreamStealth reports whether m is a multi-stream TCP/WebSocket encrypted L3
// Stealth tunnel (stealth-tcp or stealth-ws).
func (m MethodSpec) StreamStealth() bool { return m.Name == "stealth-tcp" || m.Name == "stealth-ws" }

// SupportsNoInterface reports whether m is a userspace transport that can run
// through the zero-interface port-forward engine (no per-tunnel TUN device in
// `ip a`), carrying forwarded TCP and UDP ports over its encrypted/stealth wire.
func (m MethodSpec) SupportsNoInterface() bool {
	return m.StreamStealth() ||
		m.Name == "game-dtls" || m.Name == "game-udp" || m.Name == "game-fec" || m.Name == "game-dup" ||
		m.Name == "wg-stealth" || m.Name == "rudp-fec"
}

// IsStreamStealth reports whether method names a stream-based Stealth transport.
func IsStreamStealth(method string) bool {
	m, ok := LookupMethod(method)
	return ok && m.StreamStealth()
}

// Crypt reports whether m is an encrypted layer-3 tunnel run by the engine
// with the tunnel secret: UDP-Crypt, Stealth, and L3 Gaming transports.
func (m MethodSpec) Crypt() bool {
	return m.Family == FamilyUDPCrypt || m.Family == FamilyStealth || (m.Family == FamilyGaming && m.Name != "game-kcp")
}

// Gaming reports whether m belongs to the dedicated Gaming protocol family.
func (m MethodSpec) Gaming() bool { return m.Family == FamilyGaming }

// IsGaming reports whether method names a dedicated Gaming transport.
func IsGaming(method string) bool {
	m, ok := LookupMethod(method)
	return ok && m.Gaming()
}

// IsL4 reports whether method names a layer-4 reverse transport.
func IsL4(method string) bool {
	m, ok := LookupMethod(method)
	return ok && m.L4()
}

func LookupMethod(nameOrID string) (MethodSpec, bool) {
	q := strings.ToLower(strings.TrimSpace(nameOrID))
	switch q {
	case "xgre ip", "xgre_ip", "xgreip":
		q = "xgre-ip"
	case "dtls-1.3", "dtls1.3", "dtls", "game_dtls", "gamedtls":
		q = "game-dtls"
	case "stealth_tcp", "stealthtcp":
		q = "stealth-tcp"
	case "stealth_ws", "stealthws":
		q = "stealth-ws"
	}
	id, err := strconv.Atoi(q)
	byID := err == nil && strconv.Itoa(id) == q // "07" and "+7" are not IDs
	for i := range Methods {
		if m := &Methods[i]; m.Name == q || byID && m.ID == id {
			return *m, true
		}
	}
	return MethodSpec{}, false
}

// TunnelConfig is one point-to-point tunnel as seen from this server.
type TunnelConfig struct {
	Name     string `json:"name"`
	Role     string `json:"role"` // "iran" or "kharej"
	Method   string `json:"method"`
	Index    int    `json:"index"` // selects the 10.77.<index>.0/30 subnet and default ports
	LocalIP  string `json:"local_ip"`
	RemoteIP string `json:"remote_ip"`
	// Alternates are paired by position. An omitted side reuses its primary IP.
	LocalAlternates  []string `json:"local_alternates,omitempty"`
	RemoteAlternates []string `json:"remote_alternates,omitempty"`
	// PinIPs keeps the tunnel to LocalIP and RemoteIP, see PinsIPs.
	PinIPs bool `json:"pin_ips,omitempty"`
	// PortIP is the only address of the Iran server that offers the forwarded
	// ports. Empty: LocalIP of a pinned tunnel, else every address.
	PortIP         string `json:"port_ip,omitempty"`
	TunLocal4      string `json:"tun_local4"`
	TunRemote4     string `json:"tun_remote4"`
	CarrierLocal6  string `json:"carrier_local6,omitempty"`
	CarrierRemote6 string `json:"carrier_remote6,omitempty"`
	Port           int    `json:"port"`
	MTU            int    `json:"mtu"`
	Token          string `json:"token"`
	GREKey         uint32 `json:"gre_key,omitempty"`
	// GREKeyed: this plain GRE uses a key (Index*16) because another keyless
	// GRE already joins the same two servers. Set at create, carried in the link.
	GREKeyed    bool     `json:"gre_keyed,omitempty"`
	VNI         uint32   `json:"vni,omitempty"`
	TunnelID    uint16   `json:"tunnel_id,omitempty"`
	Lanes       int      `json:"lanes,omitempty"`
	RateMbps    int      `json:"rate_mbps,omitempty"`
	Padding     int      `json:"padding,omitempty"`
	Reverse     bool     `json:"reverse,omitempty"`      // kharej initiates the connection to iran
	Carrier     bool     `json:"carrier,omitempty"`      // multi-stream BBR TCP carrier in Direct mode (enabled by TURBO/HYPER on core L3)
	DirectL4    bool     `json:"direct_l4,omitempty"`    // Layer-4 in Direct mode (iran dials kharej)
	NoInterface bool     `json:"no_interface,omitempty"` // run supported userspace transport with zero TUN interface
	Profile     string   `json:"profile,omitempty"`      // performance profile: "auto", "eco", "turbo", or "hyper"
	Ports       []string `json:"ports,omitempty"`        // forwarded on the iran side: "443" or "2053=8443"
	// ForwardHost limits the forwarded-port listeners to one address. Empty
	// binds every interface. A group member sets "127.0.0.1" so that only the
	// group's port is reachable from outside and users cannot bypass it.
	ForwardHost string `json:"forward_host,omitempty"`
	// SNI is the TLS server name and WebSocket Host of the ws/wss transports;
	// empty means the Iran IP.
	SNI              string `json:"sni,omitempty"`
	StreamTLS        bool   `json:"stream_tls,omitempty"`
	StreamPin        string `json:"stream_pin,omitempty"`
	StreamPadding    int    `json:"stream_padding,omitempty"`
	StreamJitterMS   int    `json:"stream_jitter_ms,omitempty"`
	StreamEdge       string `json:"stream_edge,omitempty"`
	QUICObfuscate    bool   `json:"quic_obfuscate,omitempty"`
	QUICCongestion   string `json:"quic_congestion,omitempty"`
	FECMode          string `json:"fec_mode,omitempty"`
	SendRealClientIP bool   `json:"send_real_client_ip,omitempty"` // send a PROXY v2 header to forwarded TCP destinations
	FakeTCPHandshake bool   `json:"faketcp_handshake,omitempty"`
	FakeTCPRSTGuard  *bool  `json:"faketcp_rst_guard,omitempty"` // nil keeps the default guard enabled
	// BackupMethod is the method both servers switch to when this one stops
	// carrying traffic (meshgate agent); empty means no failover. BackupPort is
	// its port, 0 for the method's default.
	BackupMethod string `json:"backup_method,omitempty"`
	BackupPort   int    `json:"backup_port,omitempty"`
	// QuotaGB caps total cumulative traffic (RX + TX) in GiB; 0 means unlimited.
	// QuotaOverride lets a manual start bypass an exhausted quota without being
	// auto-stopped again until reset or top-up. QuotaStopped records that the
	// agent automatically disabled this tunnel on reaching QuotaGB.
	QuotaGB       float64 `json:"quota_gb,omitempty"`
	QuotaOverride bool    `json:"quota_override,omitempty"`
	QuotaStopped  bool    `json:"quota_stopped,omitempty"`
}

// PathCount includes the primary address pair at index zero.
func (tc TunnelConfig) PathCount() int {
	return 1 + max(len(tc.LocalAlternates), len(tc.RemoteAlternates))
}

// PathIPs returns the address pair for a path. Out-of-range paths have no addresses.
func (tc TunnelConfig) PathIPs(index int) (string, string) {
	if index < 0 || index >= tc.PathCount() {
		return "", ""
	}
	local, remote := tc.LocalIP, tc.RemoteIP
	if index > 0 {
		if index <= len(tc.LocalAlternates) {
			local = tc.LocalAlternates[index-1]
		}
		if index <= len(tc.RemoteAlternates) {
			remote = tc.RemoteAlternates[index-1]
		}
	}
	return local, remote
}

// InterfaceLess reports whether tc runs through the zero-interface port-forward
// engine (either a native Layer-4 transport, or a Stealth/Gaming/UDP-Crypt
// tunnel created with NoInterface enabled). Existing TUN tunnels omit
// NoInterface (false) and keep their dedicated TUN device untouched.
func (tc TunnelConfig) InterfaceLess() bool {
	m, ok := LookupMethod(tc.Method)
	if !ok {
		return false
	}
	return m.L4() || (tc.NoInterface && m.SupportsNoInterface())
}

// SupportsStreamTLS reports whether the selected mode uses a pinned TLS identity.
func (tc TunnelConfig) SupportsStreamTLS() bool {
	m, ok := LookupMethod(tc.Method)
	if !ok {
		return false
	}
	switch m.Name {
	case "tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux", "stealth-tcp", "stealth-ws", MethodQUICDatagram:
		return true
	}
	return m.SupportsFRP && (tc.Reverse || tc.Carrier)
}

// SupportsAdaptiveFEC reports whether the selected transport can use adaptive FEC.
func (tc TunnelConfig) SupportsAdaptiveFEC() bool {
	switch tc.Method {
	case MethodQUICDatagram:
		return true
	case "game-fec", "rudp-fec":
		return !tc.NoInterface
	default:
		return false
	}
}

// NormalizeFECMode gives omitted modes their fixed, compatible default.
func NormalizeFECMode(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", FECFixed:
		return FECFixed, true
	case FECAdaptive:
		return FECAdaptive, true
	default:
		return "", false
	}
}

// NormalizeQUICCongestion accepts the QUIC congestion controllers supported by the engine.
func NormalizeQUICCongestion(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "reno":
		return "reno", true
	case "bbr":
		return "bbr", true
	default:
		return "", false
	}
}

func PeerRole(role string) string {
	if role == "iran" {
		return "kharej"
	}
	return "iran"
}

// TokenFromSecret turns what the user typed into the tunnel's 64-hex secret: a
// 64-hex value is used as is, anything else (a passphrase, 8+ characters) is
// hashed, so both servers derive the same secret from the same phrase.
func TokenFromSecret(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) == 64 {
		if _, err := hex.DecodeString(s); err == nil {
			return strings.ToLower(s), nil
		}
	}
	if len(s) < 8 {
		return "", errors.New("secret must be at least 8 characters")
	}
	sum := sha256.Sum256([]byte("ctunnel-secret|" + s))
	return hex.EncodeToString(sum[:]), nil
}

func GenerateToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// PeerConfig returns the same tunnel as the other server sees it.
func PeerConfig(tc TunnelConfig) TunnelConfig {
	p := tc
	p.Role = PeerRole(tc.Role)
	p.LocalIP, p.RemoteIP = tc.RemoteIP, tc.LocalIP
	p.PortIP = "" // an address of the Iran server only
	p.LocalAlternates = append([]string(nil), tc.RemoteAlternates...)
	p.RemoteAlternates = append([]string(nil), tc.LocalAlternates...)
	p.TunLocal4, p.TunRemote4 = tc.TunRemote4, tc.TunLocal4
	p.CarrierLocal6, p.CarrierRemote6 = tc.CarrierRemote6, tc.CarrierLocal6
	return p
}

func (tc TunnelConfig) requiresTransportSetupV1() bool {
	mode, _ := NormalizeFECMode(tc.FECMode)
	return mode == FECAdaptive || tc.FakeTCPHandshake
}

// EncodeSetupLink creates the ctunnel:// link that configures the other server.
func EncodeSetupLink(tc TunnelConfig) (string, error) {
	peer := PeerConfig(tc)
	if m, ok := LookupMethod(peer.Method); ok && m.Name == MethodQUICDatagram {
		peer.StreamTLS = true
	}
	var data any = peer
	if peer.PinIPs {
		// An older importer would use any address of its server.
		data = struct {
			PinnedV1 TunnelConfig `json:"pinned_v1"`
		}{peer}
	} else if peer.PathCount() > 1 {
		// An older importer must not silently configure only the primary path.
		data = struct {
			MultiPathV1 TunnelConfig `json:"multipath_v1"`
		}{peer}
	} else if peer.SendRealClientIP {
		// A peer that cannot relay client addresses must reject this setup.
		data = struct {
			TransportV2 TunnelConfig `json:"transport_v2"`
		}{peer}
	} else if peer.requiresTransportSetupV1() {
		// Older importers reject this envelope before they can ignore the wire options.
		data = struct {
			TransportV1 TunnelConfig `json:"transport_v1"`
		}{peer}
	} else if peer.StreamTLS {
		// Older versions reject the envelope instead of importing an unprotected tunnel.
		data = struct {
			StreamV1 TunnelConfig `json:"stream_v1"`
		}{peer}
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	return "ctunnel://" + base64.RawURLEncoding.EncodeToString(raw), nil
}

func DecodeSetupLink(link string) (TunnelConfig, error) {
	s := strings.Trim(strings.TrimSpace(link), "'\"")
	if len(s) > 8192 {
		return TunnelConfig{}, errors.New("setup link is too large")
	}
	if !strings.HasPrefix(s, "ctunnel://") {
		return TunnelConfig{}, errors.New("invalid link: must start with ctunnel://")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "ctunnel://"))
	if err != nil {
		return TunnelConfig{}, fmt.Errorf("corrupt setup link: %w", err)
	}
	var payload struct {
		TunnelConfig
		StreamV1    *TunnelConfig `json:"stream_v1"`
		TransportV1 *TunnelConfig `json:"transport_v1"`
		TransportV2 *TunnelConfig `json:"transport_v2"`
		MultiPathV1 *TunnelConfig `json:"multipath_v1"`
		PinnedV1    *TunnelConfig `json:"pinned_v1"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return TunnelConfig{}, fmt.Errorf("corrupt setup link: %w", err)
	}
	tc := payload.TunnelConfig
	switch {
	case payload.PinnedV1 != nil:
		if payload.TransportV1 != nil || payload.TransportV2 != nil || payload.StreamV1 != nil || payload.MultiPathV1 != nil || tc.Name != "" || tc.Method != "" || tc.Token != "" || !payload.PinnedV1.PinIPs {
			return TunnelConfig{}, errors.New("invalid pinned address setup link")
		}
		tc = *payload.PinnedV1
	case payload.MultiPathV1 != nil:
		if payload.TransportV1 != nil || payload.TransportV2 != nil || payload.StreamV1 != nil || tc.Name != "" || tc.Method != "" || tc.Token != "" || payload.MultiPathV1.PathCount() <= 1 {
			return TunnelConfig{}, errors.New("invalid multipath setup link")
		}
		tc = *payload.MultiPathV1
	case payload.TransportV2 != nil:
		if payload.TransportV1 != nil || payload.StreamV1 != nil || tc.Name != "" || tc.Method != "" || tc.Token != "" || !payload.TransportV2.SendRealClientIP {
			return TunnelConfig{}, errors.New("invalid transport v2 setup link")
		}
		tc = *payload.TransportV2
	case payload.TransportV1 != nil:
		if payload.StreamV1 != nil || tc.Name != "" || tc.Method != "" || tc.Token != "" || !payload.TransportV1.requiresTransportSetupV1() {
			return TunnelConfig{}, errors.New("invalid transport setup link")
		}
		tc = *payload.TransportV1
	case payload.StreamV1 != nil:
		if !payload.StreamV1.StreamTLS || tc.Name != "" || tc.Method != "" || tc.Token != "" {
			return TunnelConfig{}, errors.New("invalid protected stream setup link")
		}
		tc = *payload.StreamV1
	default:
		m, _ := LookupMethod(tc.Method)
		if tc.StreamTLS || m.Name == MethodQUICDatagram {
			return TunnelConfig{}, errors.New("protected stream setup link is missing its version envelope")
		}
	}
	if m, _ := LookupMethod(tc.Method); m.Name == MethodQUICDatagram && !tc.StreamTLS {
		return TunnelConfig{}, errors.New("QUIC DATAGRAM setup link requires pinned TLS")
	}
	if tc.PinIPs && payload.PinnedV1 == nil {
		return TunnelConfig{}, errors.New("pinned address setup link is missing its version envelope")
	}
	if tc.PathCount() > 1 && payload.MultiPathV1 == nil && payload.PinnedV1 == nil {
		return TunnelConfig{}, errors.New("multipath setup link is missing its version envelope")
	}
	if tc.SendRealClientIP && payload.TransportV2 == nil && payload.MultiPathV1 == nil && payload.PinnedV1 == nil {
		return TunnelConfig{}, errors.New("client address setup link is missing its transport v2 envelope")
	}
	if tc.requiresTransportSetupV1() && payload.TransportV1 == nil && payload.TransportV2 == nil && payload.MultiPathV1 == nil && payload.PinnedV1 == nil {
		return TunnelConfig{}, errors.New("setup link is missing its transport version envelope")
	}
	if tc.Name == "" || tc.Method == "" || tc.Token == "" {
		return TunnelConfig{}, errors.New("setup link missing required fields")
	}
	migrateTunnel(&tc)
	return tc, nil
}

// DefaultGitHubRepo is the repository the panel checks for releases, and
// DefaultInstallScriptURL is the installer the one-line command downloads.
// Both follow version.RepoSlug, so a fork is repointed by setting that alone.
var (
	DefaultGitHubRepo       = version.RepoURL
	DefaultInstallScriptURL = "https://raw.githubusercontent.com/" + version.RepoSlug + "/main/install.sh"
)

// ValidSetupLink reports whether link has the strict ctunnel://<base64url>
// shape safe to embed inside single quotes in a shell one-liner.
func ValidSetupLink(link string) bool {
	if !strings.HasPrefix(link, "ctunnel://") || len(link) <= len("ctunnel://") || len(link) > 8192 {
		return false
	}
	for _, r := range link[len("ctunnel://"):] {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// OneLineInstallCommand returns a copy-pasteable shell command for the peer
// server that downloads/installs MeshGate from GitHub and automatically applies
// the setup link. Returns "" if link fails strict syntax validation.
func OneLineInstallCommand(link string) string {
	link = strings.TrimSpace(link)
	if !ValidSetupLink(link) {
		return ""
	}
	return `sudo bash -c "$(curl -sL ` + DefaultInstallScriptURL + `)" -- --apply-link '` + link + `'`
}

// migrateTunnel upgrades renamed protocol identifiers (dtls-1.3 -> game-dtls)
// and assigns the backward-compatible default performance profile without
// altering wire behavior of existing tunnels.
func migrateTunnel(tc *TunnelConfig) {
	if strings.EqualFold(strings.TrimSpace(tc.Method), "dtls-1.3") {
		tc.Method = "game-dtls"
	}
	if strings.EqualFold(strings.TrimSpace(tc.BackupMethod), "dtls-1.3") {
		tc.BackupMethod = "game-dtls"
	}
	tc.Profile = EffectiveProfile(*tc)
}

// MikroTikCommands returns RouterOS v7 commands for the peer when that peer is a MikroTik.
// wgPeerPrivate / wgLocalPublic are only used for WireGuard.
func MikroTikCommands(tc TunnelConfig, wgPeerPrivate, wgLocalPublic string) string {
	if tc.Carrier || tc.Reverse {
		if tc.Method != "wireguard" {
			return ""
		}
	}
	n := tc.Name
	switch tc.Method {
	case "eoip":
		return fmt.Sprintf("/interface eoip add name=eoip-%s local-address=%s remote-address=%s tunnel-id=%d mtu=%d\n/ip address add address=%s/30 interface=eoip-%s",
			n, tc.RemoteIP, tc.LocalIP, tc.TunnelID, tc.MTU, tc.TunRemote4, n)
	case "6to4":
		return fmt.Sprintf("/interface 6to4 add name=sit-%s local-address=%s remote-address=%s mtu=%d\n/ipv6 address add address=%s/64 interface=sit-%s advertise=no\n/interface ipipv6 add name=ipip6-%s local-address=%s remote-address=%s mtu=%d\n/ip address add address=%s/30 interface=ipip6-%s",
			n, tc.RemoteIP, tc.LocalIP, tc.MTU+40, tc.CarrierRemote6, n, n, tc.CarrierRemote6, tc.CarrierLocal6, tc.MTU, tc.TunRemote4, n)
	case "gre", "xgre":
		if tc.Port > 0 || tc.Lanes > 1 {
			return ""
		}
		if tc.Method == "xgre" && tc.GREKey > 0 {
			return fmt.Sprintf("/interface gre add name=gre-%s local-address=%s remote-address=%s key=%d mtu=%d\n/ip address add address=%s/30 interface=gre-%s",
				n, tc.RemoteIP, tc.LocalIP, tc.GREKey, tc.MTU, tc.TunRemote4, n)
		}
		return fmt.Sprintf("/interface gre add name=gre-%s local-address=%s remote-address=%s mtu=%d\n/ip address add address=%s/30 interface=gre-%s",
			n, tc.RemoteIP, tc.LocalIP, tc.MTU, tc.TunRemote4, n)
	case "ipip":
		if tc.Port > 0 {
			return ""
		}
		return fmt.Sprintf("/interface ipip add name=ipip-%s local-address=%s remote-address=%s mtu=%d\n/ip address add address=%s/30 interface=ipip-%s",
			n, tc.RemoteIP, tc.LocalIP, tc.MTU, tc.TunRemote4, n)
	case "vxlan":
		return fmt.Sprintf("/interface vxlan add name=vxlan-%s vni=%d port=%d mtu=%d\n/interface vxlan vteps add interface=vxlan-%s remote-ip=%s\n/ip address add address=%s/30 interface=vxlan-%s",
			n, tc.VNI, tc.Port, tc.MTU, n, tc.LocalIP, tc.TunRemote4, n)
	case "wireguard":
		if tc.Reverse && tc.Role == "kharej" {
			return fmt.Sprintf("/interface wireguard add name=wg-%s listen-port=%d mtu=%d private-key=\"%s\"\n/interface wireguard peers add interface=wg-%s public-key=\"%s\" allowed-address=0.0.0.0/0\n/ip address add address=%s/30 interface=wg-%s",
				n, tc.Port, tc.MTU, wgPeerPrivate, n, wgLocalPublic, tc.TunRemote4, n)
		}
		return fmt.Sprintf("/interface wireguard add name=wg-%s listen-port=%d mtu=%d private-key=\"%s\"\n/interface wireguard peers add interface=wg-%s public-key=\"%s\" endpoint-address=%s endpoint-port=%d allowed-address=0.0.0.0/0 persistent-keepalive=25s\n/ip address add address=%s/30 interface=wg-%s",
			n, tc.Port, tc.MTU, wgPeerPrivate, n, wgLocalPublic, tc.LocalIP, tc.Port, tc.TunRemote4, n)
	}
	return ""
}

// Store is the persisted state in <dir>/state.json.
type Store struct {
	Dir        string         `json:"-"`
	GitHubRepo string         `json:"github_repo,omitempty"`
	PanelPort  int            `json:"panel_port,omitempty"`
	PanelCode  string         `json:"panel_code,omitempty"`
	ArchivedRx uint64         `json:"archived_rx,omitempty"`
	ArchivedTx uint64         `json:"archived_tx,omitempty"`
	Tunnels    []TunnelConfig `json:"tunnels"`
	// Groups are redundant services served by several tunnels at once.
	Groups []Group `json:"groups,omitempty"`
}

const (
	DefaultPanelPort = 6969
)

func GeneratePanelCode() string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// LoadStore reads <dir>/state.json, creating it on first use. A corrupt file is an
// error, never silently replaced, so existing tunnels are not lost.
func LoadStore(dir string) (*Store, error) {
	st := &Store{Dir: dir, GitHubRepo: DefaultGitHubRepo, PanelPort: DefaultPanelPort}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	switch {
	case os.IsNotExist(err):
		st.PanelCode = GeneratePanelCode()
		return st, st.Save()
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, fmt.Errorf("%s/state.json is corrupt: %w", dir, err)
	}
	st.Dir = dir
	for i := range st.Tunnels {
		migrateTunnel(&st.Tunnels[i])
	}
	if st.GitHubRepo == "" {
		st.GitHubRepo = DefaultGitHubRepo
	}
	if st.PanelPort <= 0 {
		st.PanelPort = DefaultPanelPort
	}
	if st.PanelCode == "" {
		st.PanelCode = GeneratePanelCode()
		return st, st.Save()
	}
	return st, nil
}

// Save writes state.json atomically.
func (s *Store) Save() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.Dir, ".state-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return atomicfile.Replace(tmp, filepath.Join(s.Dir, "state.json"))
}

func (s *Store) Find(name string) (TunnelConfig, bool) {
	for _, t := range s.Tunnels {
		if t.Name == name {
			return t, true
		}
	}
	return TunnelConfig{}, false
}

func (s *Store) Upsert(tc TunnelConfig) error {
	for i := range s.Tunnels {
		if s.Tunnels[i].Name == tc.Name {
			s.Tunnels[i] = tc
			return s.Save()
		}
	}
	s.Tunnels = append(s.Tunnels, tc)
	return s.Save()
}

func (s *Store) Delete(name string) error {
	out := s.Tunnels[:0]
	for _, t := range s.Tunnels {
		if t.Name != name {
			out = append(out, t)
		}
	}
	s.Tunnels = out
	return s.Save()
}
