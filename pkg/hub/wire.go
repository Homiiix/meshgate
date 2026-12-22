package hub

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
)

// Some tunnels between the same two servers break each other. xfrm-ipsec
// encrypts all GRE between the two addresses, whichever tunnel it belongs to,
// and setting up or removing xfrm-ipsec or vti deletes that policy: another
// xfrm-ipsec tunnel would go on in plain GRE. A vti also takes in the packets
// of IPIP tunnels. A test must never do that to a tunnel of the owner. Both
// sides announce themselves under h.mu before they touch a server: a test by
// its recorded pair, which stays until its tunnel is removed, the owner's
// deploy by a wireClaim. A test makes way, a deploy waits.

// wireClaim is a tunnel of the owner that is being set up.
type wireClaim struct {
	id   string // its pair
	spec PairSpec
}

// wireUser is a tunnel that is, or may soon be, up between two servers.
type wireUser struct {
	name     string
	methods  []string // with the automatic backup
	test     bool
	leftover bool // of a test that is over
}

func methodsOf(method, backup string) []string {
	if backup == "" {
		return []string{method}
	}
	return []string{method, backup}
}

// wireUsersLocked lists who uses the path between two servers, in either
// direction, except the pair id. A stopped tunnel counts: it may be started at
// any time. h.mu is held.
func (h *Hub) wireUsersLocked(id, a, b string) (out []wireUser) {
	here := func(s PairSpec) bool { return s.Iran == a && s.Kharej == b || s.Iran == b && s.Kharej == a }
	for _, p := range h.st.Pairs {
		test := activeTrial(*p)
		if p.ID == id || !here(p.PairSpec) || !test && p.IranTunnel == "" && p.KharejTunnel == "" {
			continue
		}
		left := isLeftoverTrial(*p) || isOldLeftover(*p)
		out = append(out, wireUser{name: p.Name, methods: methodsOf(p.Method, p.BackupMethod), test: test || left, leftover: left})
	}
	for c := range h.claims {
		if c.id != id && here(c.spec) {
			out = append(out, wireUser{name: c.spec.Name, methods: methodsOf(c.spec.Method, c.spec.BackupMethod)})
		}
	}
	return out
}

// touchesIPsec: setting up or removing it deletes the policy of xfrm-ipsec.
func touchesIPsec(method string) bool { return slices.Contains(conflictKeys(method), "esp") }

// carriesGRE reports whether a method sends GRE between the servers. IPIP and
// SIT exist once per server pair; a second one is carried by GRE. all holds
// every method between the two servers, this one included.
func carriesGRE(method string, all []string) bool {
	keys := conflictKeys(method)
	if method == "sit" { // not testable, so not in the table
		keys = []string{"sit"}
	}
	if slices.Contains(keys, "gre") {
		return true
	}
	for _, k := range []string{"ipip", "sit"} {
		n := 0
		for _, m := range all {
			if m == k || slices.Contains(conflictKeys(m), k) {
				n++
			}
		}
		if slices.Contains(keys, k) && n > 1 {
			return true
		}
	}
	return false
}

// ipsecClash reports whether one of two methods would break the other or
// change what it carries.
func ipsecClash(a, b string, all []string) bool {
	one := func(a, b string) bool {
		return touchesIPsec(a) && touchesIPsec(b) ||
			a == "xfrm-ipsec" && carriesGRE(b, all) ||
			// The kernel gives a vti device all IPIP between its two addresses.
			a == "vti" && slices.Contains(conflictKeys(b), "ipip")
	}
	return one(a, b) || one(b, a)
}

// clashWith returns the first method of u that method cannot run next to.
func (u wireUser) clashWith(method string, all []string) string {
	for _, m := range u.methods {
		// Nobody needs a leftover to keep working, but it would disturb the
		// measurement in every way the table knows.
		if ipsecClash(method, m, all) || u.leftover && conflicts(method, m) {
			return m
		}
	}
	return ""
}

func allMethods(users []wireUser, more ...string) []string {
	for _, u := range users {
		more = append(more, u.methods...)
	}
	return more
}

// testRefusedLocked says why a method cannot be tested now; "" if it can.
func (h *Hub) testRefusedLocked(method, iran, kharej string) string {
	return refusal(method, h.wireUsersLocked("", iran, kharej))
}

func refusal(method string, users []wireUser) string {
	all := allMethods(users, method)
	for _, u := range users {
		if m := u.clashWith(method, all); m != "" {
			if u.leftover {
				return fmt.Sprintf("not tried: test tunnel %q (%s) of an earlier test could not be removed yet and conflicts with it", u.name, m)
			}
			return fmt.Sprintf("not tried: it conflicts with the tunnel %q (%s) between the same two servers, one would break the other", u.name, m)
		}
	}
	return ""
}

// testsConflict: two methods that must not be tested at once here.
func (h *Hub) testsConflict(a, b, iran, kharej string) bool {
	if conflicts(a, b) {
		return true
	}
	h.mu.Lock()
	users := h.wireUsersLocked("", iran, kharej)
	h.mu.Unlock()
	users = slices.DeleteFunc(users, func(u wireUser) bool { return u.test && !u.leftover })
	return ipsecClash(a, b, allMethods(users, a, b))
}

// claimWire announces a deploy of the owner and waits until no test tunnel it
// conflicts with is left. Tests of such methods are refused until release.
func (h *Hub) claimWire(ctx context.Context, id string, s PairSpec) (release func(), err error) {
	c := &wireClaim{id: id, spec: s}
	h.mu.Lock()
	h.claims[c] = true
	h.mu.Unlock()
	release = func() { h.mu.Lock(); delete(h.claims, c); h.mu.Unlock() }
	for {
		h.mu.Lock()
		u, m := h.testInTheWayLocked(id, s)
		h.mu.Unlock()
		switch {
		case m == "":
			return release, nil
		case u.leftover:
			release()
			return nil, fmt.Errorf("test tunnel %q (%s) of an earlier test is still on these servers and conflicts with this one; remove it first", u.name, m)
		}
		select {
		case <-ctx.Done():
			release()
			return nil, fmt.Errorf("a running test uses %s between these servers, which conflicts with this tunnel; try again when it is finished or stopped: %w", m, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (h *Hub) testInTheWayLocked(id string, s PairSpec) (wireUser, string) {
	users := h.wireUsersLocked(id, s.Iran, s.Kharej)
	mine := methodsOf(s.Method, s.BackupMethod)
	all := allMethods(users, mine...)
	for _, u := range users {
		if !u.test {
			continue
		}
		for _, a := range mine {
			for _, b := range u.methods {
				if ipsecClash(a, b, all) {
					return u, b
				}
			}
		}
	}
	return wireUser{}, ""
}

// serverRefuses looks for conflicts the hub does not know of: tunnels made on
// a server itself, or a test tunnel that was lost. It asks only for methods
// that can have one, and refuses if a server does not answer. The method's
// pair is recorded already, so no deploy of the owner can slip in after this.
func (h *Hub) serverRefuses(ctx context.Context, method, iran, kharej string) string {
	if !slices.ContainsFunc(conflictKeys(method), func(k string) bool { return slices.Contains([]string{"esp", "gre", "ipip", "sit"}, k) }) {
		return ""
	}
	h.mu.Lock()
	owners := h.wireUsersLocked("", iran, kharej)
	h.mu.Unlock()
	owners = slices.DeleteFunc(owners, func(u wireUser) bool { return u.test && !u.leftover })
	for _, side := range [][2]string{{iran, kharej}, {kharej, iran}} {
		local, err := h.untracked(ctx, side[0])
		if err != nil {
			return fmt.Sprintf("not tried: it could conflict with a tunnel on %s, which did not list its tunnels: %v", h.nodeName(side[0]), err)
		}
		peer, _ := h.node(side[1])
		var users []wireUser
		for _, t := range local {
			if !reaches(t, peer.Address()) {
				continue
			}
			_, lost := h.testRecord(side[0], t.Name)
			users = append(users, wireUser{name: t.Name, methods: methodsOf(t.Method, t.BackupMethod), leftover: lost})
			if touchesIPsec(method) && hidesBackup(t) {
				return fmt.Sprintf("not tried: it could conflict with the tunnel %q on %s", t.Name, h.nodeName(side[0]))
			}
		}
		// Local ones first, to name them; the hub's count too: they decide
		// whether an IPIP is the second one.
		if why := refusal(method, append(users, owners...)); why != "" {
			return why + " on " + h.nodeName(side[0])
		}
	}
	return ""
}

// reaches reports whether a server's tunnel may go to address: yes unless all
// its peers are known to be others.
func reaches(t control.TunnelStatus, address string) bool {
	want := net.ParseIP(address)
	return len(t.Peers) == 0 || want == nil || slices.ContainsFunc(t.Peers, func(p string) bool {
		ip := net.ParseIP(p)
		return ip == nil || ip.IsUnspecified() || ip.Equal(want)
	})
}

// hidesBackup: an older server does not tell the backup method, which could be
// xfrm-ipsec for any tunnel that carries packets.
func hidesBackup(t control.TunnelStatus) bool {
	m, ok := catalog.LookupMethod(t.Method)
	return len(t.Peers) == 0 && (!ok || !m.L4() && !m.Addon())
}

// losesIPsec names a tunnel that would, or on an older server could, lose its
// encryption if t is removed; all is what the server lists. peer is the other
// server, empty if any may be.
func (h *Hub) losesIPsec(node, peer string, t control.TunnelStatus, all []control.TunnelStatus) string {
	if !touchesIPsec(t.Method) && !touchesIPsec(t.BackupMethod) {
		return ""
	}
	address := ""
	if n, ok := h.node(peer); ok {
		address = n.Address()
	}
	hidden := unrecorded(node, all, h.Pairs())
	for _, o := range all {
		if o.Name == t.Name || !reaches(o, address) {
			continue
		}
		if o.Method == "xfrm-ipsec" || o.BackupMethod == "xfrm-ipsec" || hidesBackup(o) && slices.ContainsFunc(hidden, func(x control.TunnelStatus) bool { return x.Name == o.Name }) {
			return o.Name
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for id := range h.st.Nodes {
		if id != node && (peer == "" || id == peer) {
			if name := stripsIPsec("vti", h.wireUsersLocked("", node, id)); name != "" {
				return name
			}
		}
	}
	return ""
}

// untracked lists the tunnels on a server that no pair of the hub records.
func (h *Hub) untracked(ctx context.Context, node string) ([]control.TunnelStatus, error) {
	// Before and after: a tunnel may be recorded or removed meanwhile.
	before := h.Pairs()
	all, err := h.listTunnels(ctx, node)
	return unrecorded(node, all, append(before, h.Pairs()...)), err
}

// unrecorded leaves the tunnels that no pair records. A tunnel with the name
// but not the methods of a recorded one is another tunnel.
func unrecorded(node string, all []control.TunnelStatus, pairs []Pair) []control.TunnelStatus {
	known := func(t control.TunnelStatus) bool {
		return slices.ContainsFunc(pairs, func(p Pair) bool {
			// A test tunnel exists before the hub has the server's answer.
			if !(p.Iran == node && p.IranTunnel == t.Name || p.Kharej == node && p.KharejTunnel == t.Name ||
				(p.Iran == node || p.Kharej == node) && activeTrial(p) && p.Name == t.Name) {
				return false
			}
			return t.Method == p.Method && (len(t.Peers) == 0 || t.BackupMethod == p.BackupMethod)
		})
	}
	return slices.DeleteFunc(slices.Clone(all), known)
}

// listTunnels asks a connected server for its tunnels, a few times if needed.
func (h *Hub) listTunnels(ctx context.Context, node string) (all []control.TunnelStatus, err error) {
	for try := range 3 {
		if try > 0 {
			select {
			case <-ctx.Done():
				return nil, err
			case <-time.After(300 * time.Millisecond):
			}
		}
		var r control.Report
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		if r, err = h.Call(cctx, node, "", control.ActStatus, control.NamePayload{}); err == nil {
			all, err = decodeResult[[]control.TunnelStatus](r)
		}
		cancel()
		if err == nil || errors.Is(err, ErrOffline) {
			break
		}
	}
	return all, err
}

// stripsIPsec names the tunnel whose encryption removing a test tunnel would
// take away; "" if there is none.
func stripsIPsec(method string, others []wireUser) string {
	if touchesIPsec(method) {
		for _, u := range others {
			if !u.test && slices.Contains(u.methods, "xfrm-ipsec") {
				return u.name
			}
		}
	}
	return ""
}

// nameFree makes sure that an older Kharej server has no tunnel with the name
// of a new test tunnel: its import would replace that one. Newer servers check
// it themselves (control.ImportPayload.Fresh), and so does every create.
func (h *Hub) nameFree(ctx context.Context, id string) error {
	p, _ := h.Pair(id)
	all, err := h.listTunnels(ctx, p.Kharej)
	if err != nil {
		return fmt.Errorf("not tried: %s did not list its tunnels: %w", h.nodeName(p.Kharej), err)
	}
	name := kharejTunnelName(p.Name)
	if slices.ContainsFunc(all, func(t control.TunnelStatus) bool { return t.Name == name }) {
		return fmt.Errorf("not tried: %s already has a tunnel named %q", h.nodeName(p.Kharej), name)
	}
	return nil
}

func (h *Hub) nodeName(id string) string {
	if n, ok := h.node(id); ok {
		return n.Name
	}
	return id
}
