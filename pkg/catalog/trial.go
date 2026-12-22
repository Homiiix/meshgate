package catalog

// TrialUDP reports whether m, as a trial deploys it, travels as plain UDP
// between the servers. Optional FOU wrapping does not count, nor do methods
// that hide UDP inside TCP.
func TrialUDP(m MethodSpec) bool {
	switch m.Name {
	case "wireguard", "fou-gre", "gue-ipip", "bareudp", "vxlan", "geneve", "udp", "udpmux", MethodQUICDatagram,
		"hysteria2", "backpack-kcp", "backhaul-ipx-udp":
		return true
	}
	return m.Family == FamilyUDPCrypt || m.Family == FamilyGaming
}
