package hub

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
)

// A server can have several addresses, and each tunnel can use its own on
// both servers. A server reports the addresses on its interfaces whenever it
// connects. What it cannot know, the owner adds: a public address that a NAT
// passes on to one of them. A pair with a chosen address is pinned: both ends
// use exactly one address (catalog.PinsIPs).

// NodeIP is an address of a server that tunnels can use.
type NodeIP struct {
	IP string `json:"ip"` // what the other server dials
	// Local is the server's own address behind IP; empty if IP itself is on
	// the server.
	Local string `json:"local,omitempty"`
	Label string `json:"label,omitempty"`
	Added bool   `json:"added,omitempty"` // by the owner, not reported by the server
}

// bindIP is the address on the server itself.
func (a NodeIP) bindIP() string {
	if a.Local != "" {
		return a.Local
	}
	return a.IP
}

var errOldPin = errors.New("the MeshGate there cannot keep a tunnel to a chosen IP; update it with: meshgate-hub server update")

var errOldPortIP = errors.New("the MeshGate there cannot offer ports on one IP only; update it with: meshgate-hub server update")

func ip4(s string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(s)).To4()
	if ip == nil || !ip.IsGlobalUnicast() {
		return "", fmt.Errorf("%q is not an IPv4 address that a tunnel can use", strings.TrimSpace(s))
	}
	return ip.String(), nil
}

// addresses lists what tunnels of this server can use, the main one first. It
// is empty as long as the server has not reported any.
func (n NodeRec) addresses() (out []NodeIP) {
	if len(n.LocalIPs) == 0 {
		return nil
	}
	add := func(a NodeIP) {
		if !slices.ContainsFunc(out, func(b NodeIP) bool { return a.IP == b.IP }) {
			out = append(out, a)
		}
	}
	labels := map[string]NodeIP{}
	for _, a := range n.IPs {
		labels[a.IP] = a
	}
	private := func(ip string) bool { return net.ParseIP(ip).IsPrivate() }
	if main, err := ip4(n.Address()); err == nil {
		a, known := labels[main]
		if !known {
			a = NodeIP{IP: main}
			if !slices.Contains(n.LocalIPs, main) {
				// Behind a NAT. With one address there is no doubt which it is.
				if len(n.LocalIPs) == 1 && private(n.LocalIPs[0]) {
					a.Local = n.LocalIPs[0]
				}
			}
		}
		if slices.Contains(n.LocalIPs, a.bindIP()) {
			add(a)
		}
	}
	for _, ip := range n.LocalIPs {
		if a, ok := labels[ip]; ok {
			add(a)
		} else if !private(ip) {
			add(NodeIP{IP: ip})
		}
	}
	for _, a := range n.IPs {
		add(a)
	}
	return out
}

// pick returns a server's address by its IP; "" is the main one.
func (n NodeRec) pick(ip string) (NodeIP, error) {
	all := n.addresses()
	if ip == "" {
		ip = n.Address()
	}
	var have []string
	for _, a := range all {
		if a.IP == ip {
			return a, nil
		}
		have = append(have, a.IP)
	}
	if len(all) == 0 {
		return NodeIP{}, fmt.Errorf("%s has not reported an IP that a tunnel can be kept to; it must be online and up to date (meshgate-hub server update)", n.Name)
	}
	return NodeIP{}, fmt.Errorf("%s has no address %s that a tunnel can use; it has %s (add another one with: meshgate-hub server ip)", n.Name, ip, strings.Join(have, ", "))
}

// pinned: the tunnel itself is kept to one IP on each server.
func (s PairSpec) pinned() bool { return s.IranIP != "" || s.KharejIP != "" }

func (s PairSpec) choosesIPs() bool { return s.pinned() || s.PortIP != "" }

// pickPorts is pick for the IP that users connect to.
func (n NodeRec) pickPorts(ip string) (NodeIP, error) {
	a, err := n.pick(ip)
	if err == nil && !n.PortIP {
		err = fmt.Errorf("%s: %w", n.Name, errOldPortIP)
	}
	return a, err
}

// checkIPsLocked validates the addresses a pair asks for.
func (h *Hub) checkIPsLocked(s *PairSpec) error {
	for _, side := range []struct {
		node string
		ip   *string
	}{{s.Iran, &s.IranIP}, {s.Kharej, &s.KharejIP}, {s.Iran, &s.PortIP}} {
		if *side.ip = strings.TrimSpace(*side.ip); *side.ip == "" {
			continue
		}
		ip, err := ip4(*side.ip)
		if err != nil {
			return err
		}
		*side.ip = ip
	}
	if len(s.Ports) == 0 {
		s.PortIP = "" // nothing to offer there
	}
	if !s.choosesIPs() {
		return nil
	}
	for _, m := range methodsOf(s.Method, s.BackupMethod) {
		if s.pinned() && !catalog.PinsIPs(m) {
			return fmt.Errorf("%s cannot be kept to chosen IPs; choose another method, or leave the IPs on automatic", m)
		}
		if s.PortIP != "" && !catalog.PortsOnIP(m) {
			return fmt.Errorf("%s cannot offer its ports on one IP: the add-on listens on every IP; choose another method, or leave the users' IP on automatic", m)
		}
	}
	iran, kharej := h.st.Nodes[s.Iran], h.st.Nodes[s.Kharej]
	if iran == nil || kharej == nil {
		return errors.New("a server was removed")
	}
	if s.PortIP != "" {
		if _, err := iran.pickPorts(s.PortIP); err != nil {
			return err
		}
	}
	if !s.pinned() {
		return nil
	}
	if _, err := iran.pick(s.IranIP); err != nil {
		return err
	}
	_, err := kharej.pick(s.KharejIP)
	return err
}

// iranBindLocked is the only address of the Iran server on which a pair would
// offer its ports if it were set up now; "" means all of them.
func (h *Hub) iranBindLocked(s PairSpec) string {
	n := h.st.Nodes[s.Iran]
	if !s.choosesIPs() || n == nil {
		return ""
	}
	a, err := n.pick(cmp.Or(s.PortIP, s.IranIP))
	if err != nil {
		return ""
	}
	return a.bindIP()
}

// followAddresses keeps a server's addresses up to date while it is connected.
func (h *Hub) followAddresses(id string, c *conn) {
	for {
		err := h.learnAddresses(context.Background(), id)
		wait := 5 * time.Minute
		switch {
		case errors.Is(err, errOldPin):
			return
		case err != nil:
			wait = 30 * time.Second
		}
		select {
		case <-c.done:
			return
		case <-time.After(wait):
		}
	}
}

// learnAddresses asks a connected server for its addresses and keeps them.
func (h *Hub) learnAddresses(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r, err := h.Call(ctx, id, "", control.ActAddresses, nil)
	if err != nil {
		if strings.Contains(err.Error(), "unsupported action") {
			h.setLocalIPs(id, nil, false) // downgraded: it would ignore a choice
			return fmt.Errorf("%s: %w", h.nodeName(id), errOldPin)
		}
		return fmt.Errorf("%s did not list its IPs: %w", h.nodeName(id), err)
	}
	res, err := decodeResult[control.AddressesResult](r)
	if err != nil {
		return fmt.Errorf("%s did not list its IPs: %w", h.nodeName(id), err)
	}
	var ips []string
	for _, s := range res.Local {
		if ip, err := ip4(s); err == nil && !slices.Contains(ips, ip) && len(ips) < maxNodeIPs {
			ips = append(ips, ip)
		}
	}
	h.setLocalIPs(id, ips, res.PortIP)
	return nil
}

const maxNodeIPs = 256

func (h *Hub) setLocalIPs(id string, ips []string, portIP bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if n := h.st.Nodes[id]; n != nil && (n.PortIP != portIP || !slices.Equal(n.LocalIPs, ips)) {
		n.LocalIPs, n.PortIP = ips, portIP
		_ = h.saveLocked()
	}
}

// pairIPs are the addresses of one tunnel. iran and kharej are set if it is
// pinned, ports if its ports have an IP of their own.
type pairIPs struct{ iran, kharej, ports NodeIP }

// chosenIPs resolves a pair's IPs with what its servers have right now.
func (h *Hub) chosenIPs(ctx context.Context, s PairSpec) (c pairIPs, err error) {
	ask := func(id string) (NodeRec, error) {
		if err := h.learnAddresses(ctx, id); err != nil {
			return NodeRec{}, err
		}
		n, ok := h.node(id)
		if !ok {
			return NodeRec{}, fmt.Errorf("unknown server %q", id)
		}
		return n, nil
	}
	present := func(n NodeRec, a NodeIP, err error) (NodeIP, error) {
		if err == nil && !slices.Contains(n.LocalIPs, a.bindIP()) {
			err = fmt.Errorf("%s has no address %s on a network interface now; it has %s", n.Name, a.bindIP(), strings.Join(n.LocalIPs, ", "))
		}
		return a, err
	}
	iran, err := ask(s.Iran)
	if err != nil {
		return c, err
	}
	if s.PortIP != "" {
		a, err := iran.pickPorts(s.PortIP)
		if c.ports, err = present(iran, a, err); err != nil {
			return c, err
		}
	}
	if !s.pinned() {
		return c, nil
	}
	a, err := iran.pick(s.IranIP)
	if c.iran, err = present(iran, a, err); err != nil {
		return c, err
	}
	kharej, err := ask(s.Kharej)
	if err != nil {
		return c, err
	}
	a, err = kharej.pick(s.KharejIP)
	c.kharej, err = present(kharej, a, err)
	return c, err
}

// SetNodeIPs replaces the addresses that the owner added to a server.
func (h *Hub) SetNodeIPs(id string, ips []NodeIP) error {
	if len(ips) > maxNodeIPs {
		return fmt.Errorf("a server can have at most %d added IPs", maxNodeIPs)
	}
	var list []NodeIP
	for _, a := range ips {
		var err error
		if a.IP, err = ip4(a.IP); err != nil {
			return err
		}
		if a.Local = strings.TrimSpace(a.Local); a.Local != "" {
			if a.Local, err = ip4(a.Local); err != nil {
				return err
			}
		}
		if a.Local == a.IP {
			a.Local = ""
		}
		if a.Label = strings.TrimSpace(a.Label); len(a.Label) > 40 || strings.ContainsAny(a.Label, "\r\n\t") {
			return errors.New("a label must be at most 40 characters without line breaks")
		}
		if slices.ContainsFunc(list, func(b NodeIP) bool { return b.IP == a.IP }) {
			return fmt.Errorf("%s is listed twice", a.IP)
		}
		a.Added = true
		list = append(list, a)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.st.Nodes[id]
	if !ok {
		return fmt.Errorf("unknown node %q", id)
	}
	after := *n
	after.IPs = list
	for _, p := range h.st.Pairs {
		var used []string
		if p.pinned() && p.Iran == id {
			used = append(used, p.IranIP)
		}
		if p.pinned() && p.Kharej == id {
			used = append(used, p.KharejIP)
		}
		if p.PortIP != "" && p.Iran == id {
			used = append(used, p.PortIP)
		}
		for _, ip := range used {
			was, err := n.pick(ip)
			if err != nil {
				continue // it was lost before
			}
			if now, err := after.pick(ip); err != nil || now.bindIP() != was.bindIP() {
				return fmt.Errorf("%s is used by tunnel %q; change that tunnel first", was.IP, p.Name)
			}
		}
	}
	n.IPs = list
	return h.saveLocked()
}
