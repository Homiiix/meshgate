package addon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"
)

// Tools that craft raw TCP packets (paqet) share their port with the kernel's
// TCP stack, which would answer every packet with a RST and track it in
// conntrack. A per-tunnel nftables table exempts the port from conntrack and
// drops the kernel's RSTs from it. The table is created just before the tool
// starts and deleted after it stops (a crash leaves it; the next start replaces it).

func fwTable(tunnel string) string { return "meshgate_raw_" + strings.ReplaceAll(tunnel, "-", "_") }

func fwRules(tunnel string, ports []int) string {
	var b strings.Builder
	t := fwTable(tunnel)
	// Creating first makes the delete succeed whether or not the table exists,
	// so the whole file applies atomically either way.
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\ntable inet %s {\n", t, t, t)
	b.WriteString("  chain pre { type filter hook prerouting priority raw; policy accept;\n")
	for _, p := range ports {
		fmt.Fprintf(&b, "    tcp dport %d notrack\n", p)
	}
	b.WriteString("  }\n  chain out { type filter hook output priority raw; policy accept;\n")
	for _, p := range ports {
		fmt.Fprintf(&b, "    tcp sport %d notrack\n", p)
	}
	b.WriteString("  }\n  chain rst { type filter hook output priority mangle; policy accept;\n")
	for _, p := range ports {
		fmt.Fprintf(&b, "    tcp sport %d tcp flags & rst == rst drop\n", p)
	}
	b.WriteString("  }\n}\n")
	return b.String()
}

var runNft = func(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func installRawPorts(tunnel string, ports []int) error { return runNft(fwRules(tunnel, ports)) }

func removeRawPorts(tunnel string) error {
	t := fwTable(tunnel)
	return runNft(fmt.Sprintf("table inet %s\ndelete table inet %s\n", t, t))
}

// Route is how this host reaches a peer: the outgoing interface, the source
// address the kernel picks, and the MAC of the next hop (gateway, or the peer
// itself on a shared link). Raw-packet tools need all three.
type Route struct {
	Dev, Src, NextHopMAC string
}

// routeTo is a variable so tests can substitute it.
var routeTo = func(peer string) (Route, error) {
	out, err := exec.Command("ip", "-j", "route", "get", peer).Output()
	if err != nil {
		return Route{}, fmt.Errorf("ip route get %s: %w", peer, err)
	}
	var rs []struct{ Dst, Gateway, Dev, Prefsrc string }
	if err := json.Unmarshal(out, &rs); err != nil || len(rs) == 0 || rs[0].Dev == "" {
		return Route{}, fmt.Errorf("no route to %s", peer)
	}
	r := Route{Dev: rs[0].Dev, Src: rs[0].Prefsrc}
	hop := rs[0].Gateway
	if hop == "" {
		hop = peer
	}
	for i := 0; i < 30; i++ {
		if mac := neighMAC(hop, r.Dev); mac != "" {
			r.NextHopMAC = mac
			return r, nil
		}
		if i == 0 { // any packet makes the kernel resolve the neighbour
			if c, err := net.Dial("udp", net.JoinHostPort(hop, "9")); err == nil {
				_, _ = c.Write([]byte{0})
				_ = c.Close()
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return Route{}, errors.New("cannot resolve the MAC address of next hop " + hop + " on " + r.Dev)
}

func neighMAC(addr, dev string) string {
	out, err := exec.Command("ip", "-j", "neigh", "show", "to", addr, "dev", dev).Output()
	if err != nil {
		return ""
	}
	var ns []struct {
		Lladdr string
		State  []string
	}
	if json.Unmarshal(out, &ns) != nil {
		return ""
	}
	for _, n := range ns {
		if _, err := net.ParseMAC(n.Lladdr); err == nil && !hasState(n.State, "FAILED") && !hasState(n.State, "INCOMPLETE") {
			return n.Lladdr
		}
	}
	return ""
}

func hasState(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
