package catalog

import (
	"strings"

	"meshgate/pkg/lazyre"
)

// Advice is plain-language guidance for picking a method: what it is good at,
// what to watch out for, and whether it encrypts. Shown after a trial.
type Advice struct {
	Pros      []string `json:"pros"`
	Cons      []string `json:"cons"`
	Encrypted bool     `json:"encrypted"`
}

var familyAdvice = map[Family]Advice{
	FamilyKernelL3: {Pros: []string{"Runs in the kernel: lowest CPU use and overhead", "Fastest option when the path allows it"},
		Cons: []string{"No encryption: add an encrypted backup or carry encrypted traffic", "Raw IP protocols are easy for DPI to spot and are sometimes blocked"}},
	FamilyKernelL2: {Pros: []string{"Kernel Ethernet bridge: carries any traffic, incl. broadcast/VLANs", "Low CPU use"},
		Cons: []string{"No encryption", "Slightly more overhead than plain L3 tunnels"}},
	FamilyUDPCrypt: {Pros: []string{"Encrypted UDP, good for real-time traffic", "Disguised as a common UDP protocol"},
		Cons: []string{"UDP is often throttled in Iran at busy hours"}, Encrypted: true},
	FamilyStealth: {Pros: []string{"Disguised traffic that passes many DPI filters", "Encrypted"},
		Cons: []string{"More CPU and some extra latency than kernel tunnels"}, Encrypted: true},
	FamilyReverseL4: {Pros: []string{"MeshGate's own encrypted transport, port forwards only", "Works through NAT and strict firewalls"},
		Cons: []string{"Userspace: more CPU than kernel tunnels at high speed"}, Encrypted: true},
	FamilyGaming: {Pros: []string{"Tuned for low, stable latency (games, calls)", "Encrypted"},
		Cons: []string{"UDP-based: can be throttled; uses more bandwidth (FEC/dup variants)"}, Encrypted: true},
	FamilyAddon: {Pros: []string{"Well-known third-party tool, pinned and verified by MeshGate"},
		Cons: []string{"Userspace process: more CPU than kernel tunnels", "Port forwards only (no tunnel IPs)"}, Encrypted: true},
}

// methodAdvice adds what is specific to a method on top of its family's advice.
var methodAdvice = map[string]Advice{
	"gre":        {Pros: []string{"The most common Iran↔abroad tunnel; MikroTik compatible"}, Cons: []string{"IP protocol 47: some datacenters block it"}},
	"ipip":       {Pros: []string{"Smallest overhead (20 bytes)"}, Cons: []string{"IP protocol 4 is blocked on many Iranian paths"}},
	"sit":        {Cons: []string{"Carries IPv6 only: cannot forward IPv4 ports (use 6to4)"}},
	"gretap":     {Pros: []string{"GRE with Ethernet frames"}, Cons: []string{"IP protocol 47: some datacenters block it"}},
	"eoip":       {Pros: []string{"MikroTik EoIP compatible"}, Cons: []string{"Often dropped by filters that only allow standard GRE"}},
	"vxlan":      {Pros: []string{"Runs over UDP, so it passes where GRE is blocked"}, Cons: []string{"UDP 4789-style traffic can be throttled"}},
	"geneve":     {Pros: []string{"Runs over UDP, so it passes where GRE is blocked"}, Cons: []string{"UDP can be throttled"}},
	"wireguard":  {Pros: []string{"Strong, fast kernel encryption"}, Cons: []string{"Easily fingerprinted and often throttled or blocked in Iran", "Needs wireguard-tools installed"}, Encrypted: true},
	"xfrm-ipsec": {Pros: []string{"Kernel IPsec encryption, low CPU"}, Cons: []string{"ESP (IP protocol 50) is blocked on some paths"}, Encrypted: true},
	"tcp":        {Pros: []string{"Plain TCP: the most likely to pass any firewall"}},
	"wss":        {Pros: []string{"Looks like HTTPS WebSocket; works behind CDNs"}},
	"faketcp":    {Pros: []string{"UDP speed while looking like TCP to filters"}, Cons: []string{"Raw sockets; needs root firewall rules"}},
	"icmp":       {Pros: []string{"Rides on ping: works when TCP/UDP to abroad is cut"}, Cons: []string{"Low throughput; ICMP may be rate-limited"}},
	"quic-v1":    {Pros: []string{"QUIC: fast on lossy links"}, Cons: []string{"UDP/QUIC is throttled at times in Iran"}},
	"frp":        {Pros: []string{"Reverse: Kharej connects to Iran, so Iran needs no inbound from abroad", "Mature and widely used"}},
	"rathole":    {Pros: []string{"Reverse, Noise-encrypted, very light"}},
	"chisel":     {Pros: []string{"Reverse over SSH-in-WebSocket: looks like web traffic"}},
	"gost":       {Pros: []string{"Reverse TLS relay, flexible"}},
	"hysteria2":  {Pros: []string{"Very fast on lossy or long links (aggressive congestion control)", "Salamander obfuscation hides the QUIC handshake"}, Cons: []string{"UDP: can be throttled at busy hours"}},
	"backpack":   {Pros: []string{"Stealth transport popular in Iran"}},
	"xray":       {Pros: []string{"VLESS reverse over TLS 1.3: looks like normal HTTPS"}},
	"xray-reality": {Pros: []string{"REALITY: borrows a real site's TLS identity; very hard to detect"},
		Cons: []string{"Needs a real TLS 1.3 site name (SNI)"}},
	"pingtunnel":        {Pros: []string{"Rides on ping (ICMP): survives when TCP/UDP is cut"}, Cons: []string{"Low throughput"}},
	"paqet":             {Pros: []string{"KCP over crafted TCP packets: fast and hard to classify"}, Cons: []string{"Raw packets; adds root nftables rules while running"}},
	"udp2raw":           {Pros: []string{"Disguises UDP as TCP"}, Cons: []string{"Carries UDP only", "Raw packets; adds root firewall rules while running"}},
	"waterwall":         {Pros: []string{"Pre-opened encrypted links: new connections start instantly"}, Cons: []string{"Uses 2 ports per forward"}},
	"backhaul":          {Pros: []string{"Simple TCP reverse tunnel; UDP-over-TCP on each forward"}},
	"backhaul-tcpmux":   {Pros: []string{"Muxed TCP: many streams over one connection"}},
	"backhaul-xtcpmux":  {Pros: []string{"X-TCP mux: alternate multiplexed TCP transport"}},
	"backhaul-ws":       {Pros: []string{"WebSocket handshake: passes filters that allow HTTP upgrades"}},
	"backhaul-wss":      {Pros: []string{"TLS-encrypted WebSocket: looks like HTTPS traffic"}},
	"backhaul-wsmux":    {Pros: []string{"Multiplexed WebSocket streams"}},
	"backhaul-wssmux":   {Pros: []string{"TLS-encrypted multiplexed WebSocket: looks like HTTPS"}},
	"backhaul-xwsmux":   {Pros: []string{"X-WebSocket + mux: alternate WebSocket transport"}},
	"backhaul-anytls":   {Pros: []string{"AnyTLS borrows a real site's TLS identity via SNI"}, Cons: []string{"Use an SNI host reachable from Iran"}},
	"backhaul-tun":      {Pros: []string{"TUN mode using TCP encapsulation; MeshGate relays the Kharej TUN address to the target"}, Cons: []string{"TCP forwards only", "Requires a TUN device on both servers"}},
	"backhaul-ipx-icmp": {Pros: []string{"ICMP raw-packet profile; encrypted with a MeshGate-derived PSK"}, Cons: []string{"Raw sockets; drops RSTs for the peer while running", "Extra memory for the packet ring", "TCP forwards only"}},
	"backhaul-ipx-ipip": {Pros: []string{"IPIP raw-packet profile; encrypted with a MeshGate-derived PSK"}, Cons: []string{"Raw sockets; drops RSTs for the peer while running", "Extra memory for the packet ring", "TCP forwards only"}},
	"backhaul-ipx-udp":  {Pros: []string{"UDP raw-packet profile; encrypted with a MeshGate-derived PSK"}, Cons: []string{"Raw sockets; drops RSTs for the peer while running", "Extra memory for the packet ring", "TCP forwards only"}},
	"backhaul-ipx-tcp":  {Pros: []string{"TCP raw-packet profile; encrypted with a MeshGate-derived PSK"}, Cons: []string{"Raw sockets; drops RSTs for the peer while running", "Extra memory for the packet ring", "TCP forwards only"}},
	"backhaul-ipx-gre":  {Pros: []string{"GRE raw-packet profile; encrypted with a MeshGate-derived PSK"}, Cons: []string{"Raw sockets; drops RSTs for the peer while running", "Extra memory for the packet ring", "TCP forwards only"}},
	"backhaul-ipx-bip":  {Pros: []string{"BIP raw-packet profile; encrypted with a MeshGate-derived PSK"}, Cons: []string{"Raw sockets; drops RSTs for the peer while running", "Extra memory for the packet ring", "TCP forwards only"}},
}

// plaintextMethods are add-on tools whose pinned setup carries no encryption
// even though the add-on family usually does.
var plaintextMethods = map[string]bool{
	"backhaul": true, "backhaul-tcpmux": true, "backhaul-xtcpmux": true, "backhaul-ws": true,
	"backhaul-wsmux": true, "backhaul-xwsmux": true, "backhaul-tun": true,
}

// AdviceFor returns the merged family and method advice.
func AdviceFor(name string) Advice {
	m, ok := LookupMethod(name)
	if !ok {
		return Advice{}
	}
	a := familyAdvice[m.Family]
	out := Advice{Pros: append([]string(nil), a.Pros...), Cons: append([]string(nil), a.Cons...), Encrypted: a.Encrypted}
	if s, ok := methodAdvice[m.Name]; ok {
		out.Pros = append(s.Pros, out.Pros...)
		out.Cons = append(s.Cons, out.Cons...)
		if s.Encrypted {
			out.Encrypted = true
		}
	}
	if plaintextMethods[m.Name] {
		out.Encrypted = false
		out.Cons = append([]string{"Transport is not encrypted: the token only authenticates the client"}, out.Cons...)
	}
	return out
}

// BackupCompatible reports whether backup can be primary's automatic fallback
// method (the engine swaps transports within the same mode: packet tunnels
// back up packet tunnels, port forwards back up port forwards; add-ons are
// separate programs and cannot be swapped in).
func BackupCompatible(primary, backup string) bool {
	pm, ok1 := LookupMethod(primary)
	bm, ok2 := LookupMethod(backup)
	if !ok1 || !ok2 || pm.Name == bm.Name || pm.Addon() || bm.Addon() || pm.IPv6Underlay != bm.IPv6Underlay {
		return false
	}
	return pm.L4() == bm.L4()
}

// aptName is a plausible Debian package name that apt treats as "install":
// it must end in a letter or digit (a trailing '-' means remove, '+' install,
// both apt operand syntax). Anything else is not echoed into a command.
var aptName = lazyre.New(`^[a-z0-9][a-z0-9.+-]{0,61}[a-z0-9]$`)

// ExplainFailure turns a raw deploy/test error into a plain reason and a next
// step. Unknown errors are returned as they are.
func ExplainFailure(method, err string) (reason, action string) {
	low := strings.ToLower(err)
	switch {
	case strings.HasPrefix(low, "not tried: "):
		return err, "Test it when the conflicting tunnel is gone, or between other servers"
	case strings.Contains(low, "is not installed"):
		pkg := "the missing package"
		// Index the original text: lowercasing can change byte lengths.
		if i := strings.Index(err, " is not installed"); i > 0 {
			if f := strings.Fields(err[:i]); len(f) > 0 {
				pkg = f[len(f)-1]
			}
		}
		if pkg == "the missing package" || !aptName.MatchString(pkg) {
			return "A required package is missing on a server", "See the error text for the package name and install it with apt-get"
		}
		return pkg + " is missing on a server", "Install it on that server: apt-get update && apt-get install -y " + pkg
	case strings.Contains(low, "is not local"):
		return "The forwarded target is another machine, so MeshGate cannot check the far end of this tunnel", "Check your service through the tunnel yourself, or forward to a port on the Kharej server"
	case strings.Contains(low, "cannot be verified"):
		return "The forwarded target port is used by your own service, so MeshGate could not check the far end", "Test with a free target port, or check your service through the tunnel yourself"
	case strings.Contains(low, "file exists"):
		return "Another tunnel of the same kind already runs between these two servers (for example your own GRE, SIT or IPIP tunnel), and no keyed alternative was chosen", "Redeploy the tunnel on the updated version so MeshGate keys it automatically, or stop the conflicting tunnel"
	case strings.Contains(low, "iptables is required"):
		return "iptables is missing on a server", "Install it: apt-get update && apt-get install -y iptables"
	case strings.Contains(low, "carries only ipv6"):
		return "This method carries IPv6 only, so IPv4 ports cannot be forwarded", "Use 6to4 or another method"
	case strings.Contains(low, "end-to-end probe failed") || strings.Contains(low, "peer not reachable") || strings.Contains(low, "no answer from the far end"):
		if m, ok := LookupMethod(method); ok && (m.Family == FamilyKernelL3 || m.Family == FamilyKernelL2) {
			return "The tunnel came up but no traffic crossed it: the network between the servers drops this packet type", "Pick a working method; this is the path, not MeshGate"
		}
		return "The tool started but traffic did not get through", "Likely filtered on this path; pick a working method or try again at a quieter hour"
	case strings.Contains(low, "connection to node lost"):
		return "A server's connection to the hub dropped before it answered", "Try again once the server shows Connected; anything it left behind is removed first"
	case strings.Contains(low, "timed out") || strings.Contains(low, "deadline exceeded"):
		return "No answer in time", "Try again; if it keeps failing, the path is likely filtered for this method"
	case strings.Contains(low, "offline") || strings.Contains(low, "not connected"):
		return "A server is offline in the hub", "Check meshgate-node on that server: systemctl status meshgate-node"
	}
	return err, ""
}
