package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
)

// A Group is one public port on an Iran server served by several pairs (each
// to a different Kharej server, or the same one by different methods), with
// automatic failover, balancing or sticky sessions. The Iran node runs it;
// the hub keeps the definition and re-applies it whenever a member changes.

// GroupMemberSpec is one member: a pair and the service port on its Kharej side.
type GroupMemberSpec struct {
	Pair   string `json:"pair"`
	Target int    `json:"target"`
	Weight int    `json:"weight,omitempty"`
}

// GroupSpec is what the owner edits.
type GroupSpec struct {
	Name    string            `json:"name"`
	Iran    string            `json:"iran"`
	Port    int               `json:"port"`
	Policy  string            `json:"policy,omitempty"`
	Members []GroupMemberSpec `json:"members"`
}

// Group is a stored group with its deployment state.
type Group struct {
	GroupSpec
	ID        string         `json:"id"`
	State     string         `json:"state"`
	LastError string         `json:"last_error,omitempty"`
	Local     map[string]int `json:"local,omitempty"` // pair id -> loopback port on Iran
	Updated   time.Time      `json:"updated"`
}

func (h *Hub) validateGroup(s *GroupSpec, existingID string) error {
	s.Name = strings.ToLower(strings.TrimSpace(s.Name))
	if !pairName.MatchString(s.Name) || len(s.Name) > 10 {
		return errors.New("group name must be 1-10 characters: a-z, 0-9 and '-'")
	}
	if _, ok := h.st.Nodes[s.Iran]; !ok {
		return fmt.Errorf("unknown server %q", s.Iran)
	}
	if s.Port < 1 || s.Port > 65535 {
		return errors.New("public port must be 1-65535")
	}
	policy, ok := catalog.NormalizeGroupPolicy(s.Policy)
	if !ok {
		return fmt.Errorf("unknown policy %q (use %s)", s.Policy, strings.Join(catalog.GroupPolicies, ", "))
	}
	s.Policy = policy
	if len(s.Members) == 0 {
		return errors.New("a group needs at least one member")
	}
	if len(s.Members) > 16 {
		return errors.New("a group serves at most 16 members")
	}
	seen := map[string]bool{}
	for i, m := range s.Members {
		p, ok := h.st.Pairs[m.Pair]
		if !ok {
			return fmt.Errorf("member %d: unknown tunnel %q", i+1, m.Pair)
		}
		if seen[m.Pair] {
			return fmt.Errorf("tunnel %q is listed twice", p.Name)
		}
		seen[m.Pair] = true
		if activeTrial(*p) {
			return fmt.Errorf("tunnel %q: %w", p.Name, errActiveTrial)
		}
		if h.clearing[m.Pair] {
			return fmt.Errorf("tunnel %q is a leftover of a test and is being removed", p.Name)
		}
		if p.Iran != s.Iran {
			return fmt.Errorf("tunnel %q starts on another Iran server; every member must start on the group's server", p.Name)
		}
		mm, _ := catalog.LookupMethod(p.Method)
		if !mm.L4() || mm.Addon() {
			return fmt.Errorf("tunnel %q uses %s; group members need a built-in port-forward method (tcp, ws, wss, udp, quic-v1, ...)", p.Name, p.Method)
		}
		if m.Target < 1 || m.Target > 65535 {
			return fmt.Errorf("tunnel %q needs the service port on its Kharej server", p.Name)
		}
		if m.Weight < 0 || m.Weight > 100 {
			return fmt.Errorf("tunnel %q weight must be 0-100", p.Name)
		}
		for _, g := range h.st.Groups {
			if g.ID == existingID {
				continue
			}
			for _, om := range g.Members {
				if om.Pair == m.Pair {
					return fmt.Errorf("tunnel %q is already in group %q", p.Name, g.Name)
				}
			}
		}
	}
	for _, g := range h.st.Groups {
		if g.ID == existingID {
			continue
		}
		if g.Name == s.Name {
			return fmt.Errorf("a group named %q already exists", s.Name)
		}
		if g.Iran == s.Iran && g.Port == s.Port {
			return fmt.Errorf("port %d on that server is already group %q", s.Port, g.Name)
		}
	}
	return nil
}

// PutGroup creates (empty id) or replaces a group definition; DeployGroup
// applies it on the Iran server.
func (h *Hub) PutGroup(id string, s GroupSpec) (Group, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.st.Groups == nil {
		h.st.Groups = map[string]*Group{}
	}
	if id != "" {
		if _, ok := h.st.Groups[id]; !ok {
			return Group{}, fmt.Errorf("unknown group %q", id)
		}
	}
	if err := h.validateGroup(&s, id); err != nil {
		return Group{}, err
	}
	if id == "" {
		id = control.NewID()[:12]
	}
	g := &Group{GroupSpec: s, ID: id, State: StatePending, Updated: time.Now()}
	if old, ok := h.st.Groups[id]; ok {
		// The node knows the group by name and server: changing either would
		// leave the old one running there. Delete and recreate instead.
		if old.Name != s.Name || old.Iran != s.Iran {
			return Group{}, errors.New("a group's name and Iran server cannot change; delete it and create a new one")
		}
		g.Local = old.Local
		h.leaveLocked(old, s.Members)
	}
	h.st.Groups[id] = g
	for _, m := range s.Members {
		// A leftover test tunnel in a group is the owner's from now on, also
		// after it leaves the group.
		if p := h.st.Pairs[m.Pair]; p.Trial || isOldLeftover(*p) {
			p.Trial, p.LastError = false, ""
			h.forgetTestLocked(p.TestID)
		}
	}
	return *g, h.saveLocked()
}

// leaveLocked records which port the tunnels listen on that are in g but not
// among the members that stay.
func (h *Hub) leaveLocked(g *Group, stay []GroupMemberSpec) {
	for _, m := range g.Members { // Local can still list one that left before
		p, port := h.st.Pairs[m.Pair], g.Local[m.Pair]
		if p != nil && port != 0 && !slices.ContainsFunc(stay, func(s GroupMemberSpec) bool { return s.Pair == m.Pair }) {
			p.HeldPort = port
		}
	}
}

func (h *Hub) Groups() []Group {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Group, 0, len(h.st.Groups))
	for _, g := range h.st.Groups {
		out = append(out, *g)
	}
	return out
}

func (h *Hub) group(id string) (Group, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	g, ok := h.st.Groups[id]
	if !ok {
		return Group{}, false
	}
	return *g, true
}

func (h *Hub) setGroup(id string, f func(*Group)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if g, ok := h.st.Groups[id]; ok {
		f(g)
		g.Updated = time.Now()
		_ = h.saveLocked()
	}
}

// groupOf returns the group a pair belongs to.
func (h *Hub) groupOf(pairID string) (Group, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, g := range h.st.Groups {
		for _, m := range g.Members {
			if m.Pair == pairID {
				return *g, true
			}
		}
	}
	return Group{}, false
}

// DeployGroup applies a group on its Iran server. Every member pair must be
// deployed (the node needs its tunnel name).
func (h *Hub) DeployGroup(ctx context.Context, id string) (Group, error) {
	g, ok := h.group(id)
	if !ok {
		return Group{}, fmt.Errorf("unknown group %q", id)
	}
	fail := func(err error) (Group, error) {
		h.setGroup(id, func(q *Group) { q.State, q.LastError = StateFailed, err.Error() })
		g, _ := h.group(id)
		return g, err
	}
	cg := catalog.Group{Name: g.Name, Port: g.Port, Policy: g.Policy}
	tunnelPair := map[string]string{}
	for _, m := range g.Members {
		p, ok := h.Pair(m.Pair)
		if !ok {
			return fail(fmt.Errorf("member tunnel %s was deleted; edit the group", m.Pair))
		}
		if p.IranTunnel == "" {
			return fail(fmt.Errorf("member tunnel %q is not deployed yet", p.Name))
		}
		cg.Members = append(cg.Members, catalog.GroupMember{Tunnel: p.IranTunnel, Target: m.Target, Weight: m.Weight})
		tunnelPair[p.IranTunnel] = m.Pair
	}
	r, err := h.Call(ctx, g.Iran, "group:"+id, control.ActGroupPut, control.GroupPayload{Group: cg})
	if err != nil {
		return fail(err)
	}
	stored, err := decodeResult[catalog.Group](r)
	if err != nil {
		return fail(fmt.Errorf("server answered without the group: %w", err))
	}
	local := map[string]int{}
	for _, m := range stored.Members {
		if pid, ok := tunnelPair[m.Tunnel]; ok {
			local[pid] = m.Local
		}
	}
	h.setGroup(id, func(q *Group) { q.State, q.LastError, q.Local = StateHealthy, "", local })
	g, _ = h.group(id)
	return g, nil
}

// RemoveGroup removes a group on its Iran server, then forgets it. The member
// tunnels go back to working on their own.
func (h *Hub) RemoveGroup(ctx context.Context, id string, force bool) error {
	g, ok := h.group(id)
	if !ok {
		return fmt.Errorf("unknown group %q", id)
	}
	if _, err := h.Call(ctx, g.Iran, "group:"+id, control.ActGroupRemove, control.NamePayload{Name: g.Name}); err != nil && !force {
		h.setGroup(id, func(q *Group) { q.State, q.LastError = StateDegraded, "remove: "+err.Error() })
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if g := h.st.Groups[id]; g != nil {
		h.leaveLocked(g, nil)
	}
	delete(h.st.Groups, id)
	return h.saveLocked()
}

// GroupStatus asks the Iran server for the group's live member health.
func (h *Hub) GroupStatus(ctx context.Context, id string) (json.RawMessage, error) {
	g, ok := h.group(id)
	if !ok {
		return nil, fmt.Errorf("unknown group %q", id)
	}
	r, err := h.Call(ctx, g.Iran, "group:"+id, control.ActGroupStatus, control.NamePayload{Name: g.Name})
	if err != nil {
		return nil, err
	}
	return r.Result, nil
}

// reapplyGroupFor re-applies the group a pair belongs to after the pair was
// (re)deployed: creating the Iran tunnel again resets its ports, which would
// take it out of the group.
func (h *Hub) reapplyGroupFor(ctx context.Context, pairID string) {
	if g, ok := h.groupOf(pairID); ok {
		_, _ = h.DeployGroup(ctx, g.ID)
	}
}

// errInGroup refuses removing a pair that a group still uses.
func (h *Hub) errInGroup(pairID string) error {
	if g, ok := h.groupOf(pairID); ok {
		return fmt.Errorf("this tunnel is a member of group %q; remove it from the group first", g.Name)
	}
	return nil
}
