package catalog

import (
	"errors"
	"fmt"
	"strings"

	"meshgate/pkg/lazyre"
)

// groupNameRe and maxGroupNameLen mirror the tunnel name rules, so a group and a
// tunnel are named the same way in the CLI and the panel.
var groupNameRe = lazyre.New(`^[a-z0-9][a-z0-9-]*$`)

const maxGroupNameLen = 10

// GroupMember is one exit location of a group.
//
// Target is the port the service listens on at the far end (the Xray inbound on
// the Kharej server). Local is the loopback port this side forwards to, which is
// what the group's balancer dials. Giving each member its own loopback port lets
// one member tunnel per location exist while the group owns the only public
// port.
type GroupMember struct {
	Tunnel string `json:"tunnel"`
	Target int    `json:"target"`
	Local  int    `json:"local"`
	Weight int    `json:"weight,omitempty"`
}

// Group is one public port served by several member tunnels at different
// locations, with automatic switchover between them.
type Group struct {
	Name   string `json:"name"`
	Port   int    `json:"port"`
	Policy string `json:"policy,omitempty"` // failover | balance | sticky
	// ProxyProtocol makes the group send a PROXY v2 header, so the panel on the
	// far side logs the real client address instead of the group's loopback.
	ProxyProtocol bool `json:"proxy_protocol,omitempty"`
	// ProbeSeconds is the active health probe interval; 0 uses the runtime
	// default, negative disables probing.
	ProbeSeconds int `json:"probe_seconds,omitempty"`
	// IdleSeconds bounds an idle UDP flow.
	IdleSeconds int           `json:"idle_seconds,omitempty"`
	Members     []GroupMember `json:"members"`
}

// Policies accepted by a group. Kept here so the CLI, the panel and the bot all
// validate against one list.
var GroupPolicies = []string{"failover", "balance", "sticky"}

// NormalizeGroup validates a group against the tunnels on this server and fills
// the fields a user may leave out. It refuses anything that would make two
// listeners fight over a port, which is the failure that produces a confusing
// half-working group at 3am.
func NormalizeGroup(g *Group, tunnels []TunnelConfig, groups []Group) error {
	g.Name = strings.ToLower(strings.TrimSpace(g.Name))
	if g.Name == "" {
		return errors.New("group needs a name")
	}
	if !groupNameRe.MatchString(g.Name) || len(g.Name) > maxGroupNameLen {
		return fmt.Errorf("group name %q must be 1-%d characters of a-z, 0-9 and -", g.Name, maxGroupNameLen)
	}
	for _, other := range groups {
		if other.Name == g.Name {
			continue
		}
		if other.Port == g.Port && g.Port != 0 {
			return fmt.Errorf("port %d is already the group %q", g.Port, other.Name)
		}
	}

	policy, ok := NormalizeGroupPolicy(g.Policy)
	if !ok {
		return fmt.Errorf("unknown policy %q (use %s)", g.Policy, strings.Join(GroupPolicies, ", "))
	}
	g.Policy = policy

	if len(g.Members) == 0 {
		return errors.New("group needs at least one member")
	}
	if len(g.Members) > 16 {
		return errors.New("a group serves at most 16 members")
	}

	// Ports already spoken for on this server: tunnel carrier ports, forwarded
	// ports and other groups' public ports.
	// Ports about to be rewritten for the members themselves must not block the
	// group: converting a standalone tunnel into a member is the normal path.
	memberUnderEdit := map[string]bool{}
	for _, m := range g.Members {
		memberUnderEdit[strings.TrimSpace(m.Tunnel)] = true
	}

	used := map[int]bool{}
	for _, tc := range tunnels {
		if memberUnderEdit[tc.Name] {
			if tc.Port > 0 {
				used[tc.Port] = true
			}
			continue
		}
		if tc.Port > 0 {
			used[tc.Port] = true
		}
		for _, p := range tc.Ports {
			if listen, _, found := strings.Cut(p, "="); found {
				var n int
				if _, err := fmt.Sscanf(listen, "%d", &n); err == nil {
					used[n] = true
				}
			} else if n, err := atoiPort(p); err == nil {
				used[n] = true
			}
		}
	}
	for _, other := range groups {
		if other.Name == g.Name {
			continue
		}
		used[other.Port] = true
		for _, m := range other.Members {
			if m.Local > 0 {
				used[m.Local] = true
			}
		}
	}

	if g.Port == 0 {
		return errors.New("group needs a public port")
	}
	if g.Port < 1 || g.Port > 65535 {
		return fmt.Errorf("group port %d is out of range", g.Port)
	}
	// The public port must be free: a tunnel already listening on it, or another
	// group, would mean one of the two silently fails to bind.
	if used[g.Port] {
		return fmt.Errorf("port %d is already used by a tunnel or another group", g.Port)
	}
	used[g.Port] = true

	seenTunnel := map[string]bool{}
	seenLocal := map[int]bool{}
	for i := range g.Members {
		m := &g.Members[i]
		m.Tunnel = strings.TrimSpace(m.Tunnel)
		if m.Tunnel == "" {
			return fmt.Errorf("member %d needs a tunnel name", i+1)
		}
		if seenTunnel[m.Tunnel] {
			return fmt.Errorf("tunnel %q appears twice in the group", m.Tunnel)
		}
		seenTunnel[m.Tunnel] = true

		var tc TunnelConfig
		var found bool
		for _, t := range tunnels {
			if t.Name == m.Tunnel {
				tc, found = t, true
				break
			}
		}
		if !found {
			return fmt.Errorf("member tunnel %q does not exist", m.Tunnel)
		}
		if !tc.InterfaceLess() {
			return fmt.Errorf("member tunnel %q must use a Layer-4 or zero-interface method; a group cannot steer a kernel tunnel", m.Tunnel)
		}
		// Member health comes from the engine's authenticated-link counter;
		// add-on tools (rathole, frp, ...) do not publish one, so an add-on
		// member would always look down and never carry traffic.
		if mm, ok := LookupMethod(tc.Method); ok && mm.Addon() {
			return fmt.Errorf("member tunnel %q uses the add-on %s; groups need a built-in Layer-4 method (tcp, ws, wss, udp, quic-v1, ...) so member health can be checked", m.Tunnel, tc.Method)
		}
		if m.Target < 1 || m.Target > 65535 {
			return fmt.Errorf("member %q needs a target port (the service port on the far side)", m.Tunnel)
		}
		if m.Weight < 0 || m.Weight > 100 {
			return fmt.Errorf("member %q weight must be 0-100", m.Tunnel)
		}
		if m.Weight == 0 {
			m.Weight = 1
		}
		if m.Local == 0 {
			p, err := nextLocalPort(used)
			if err != nil {
				return err
			}
			m.Local = p
		}
		if m.Local < 1024 || m.Local > 65535 {
			return fmt.Errorf("member %q local port %d is out of range", m.Tunnel, m.Local)
		}
		// A port the user supplied must be free; one we just allocated is not
		// in the used set yet, so checking unconditionally would reject it.
		if seenLocal[m.Local] || used[m.Local] {
			return fmt.Errorf("member %q local port %d is already in use", m.Tunnel, m.Local)
		}
		used[m.Local] = true
		seenLocal[m.Local] = true
	}
	if g.ProbeSeconds > 3600 {
		return errors.New("probe interval must be at most 3600 seconds")
	}
	if g.IdleSeconds < 0 || g.IdleSeconds > 86400 {
		return errors.New("idle timeout must be 0-86400 seconds")
	}
	return nil
}

// NormalizeGroupPolicy maps user spellings onto the three real policies.
func NormalizeGroupPolicy(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "failover", "active-passive", "primary":
		return "failover", true
	case "balance", "round-robin", "rr", "weighted":
		return "balance", true
	case "sticky", "affinity", "hash", "session":
		return "sticky", true
	}
	return "", false
}

// atoiPort parses a bare port string.
func atoiPort(s string) (int, error) {
	n := 0
	if _, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n); err != nil {
		return 0, err
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %d out of range", n)
	}
	return n, nil
}

// nextLocalPort picks a free loopback port for a member forward. The range is
// above the default carrier ports (24000+index) and below ephemeral space, so a
// member forward never collides with a tunnel's own port.
func nextLocalPort(used map[int]bool) (int, error) {
	const base, top = 30000, 30999
	for p := base; p <= top; p++ {
		if !used[p] {
			return p, nil
		}
	}
	return 0, errors.New("no free local port left for a group member (30000-30999)")
}

// MemberTunnel returns the member tunnel's config adjusted so it serves the
// group: it forwards its loopback port to the member's target and stops
// listening on every interface.
func (g Group) MemberTunnel(tc TunnelConfig, m GroupMember) TunnelConfig {
	out := tc
	out.ForwardHost = "127.0.0.1"
	out.Ports = []string{fmt.Sprintf("%d=%d", m.Local, m.Target)}
	return out
}

// GroupForTunnel reports the group a tunnel belongs to, if any.
func GroupForTunnel(name string, groups []Group) (Group, bool) {
	for _, g := range groups {
		for _, m := range g.Members {
			if m.Tunnel == name {
				return g, true
			}
		}
	}
	return Group{}, false
}

// FindGroup returns a group by name.
func (s *Store) FindGroup(name string) (Group, bool) {
	for _, g := range s.Groups {
		if g.Name == name {
			return g, true
		}
	}
	return Group{}, false
}

// UpsertGroup stores a group and saves the state file.
func (s *Store) UpsertGroup(g Group) error {
	for i := range s.Groups {
		if s.Groups[i].Name == g.Name {
			s.Groups[i] = g
			return s.Save()
		}
	}
	s.Groups = append(s.Groups, g)
	return s.Save()
}

// DeleteGroup removes a group and saves the state file.
func (s *Store) DeleteGroup(name string) error {
	out := s.Groups[:0]
	for _, g := range s.Groups {
		if g.Name != name {
			out = append(out, g)
		}
	}
	s.Groups = out
	return s.Save()
}
