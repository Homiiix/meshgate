package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"meshgate/pkg/catalog"
	"meshgate/pkg/tunnel"
)

// GroupExecutor is the optional group half of an Executor. A node whose
// executor lacks it answers group operations with a clear error.
type GroupExecutor interface {
	PutGroup(g catalog.Group) (catalog.Group, error)
	RemoveGroup(name string) error
	GroupStatus(name string) (json.RawMessage, error)
}

var errNoGroups = errors.New("this server's MeshGate does not support groups yet; update it")

// PutGroup creates or replaces a group. Replacing first restores the old
// members to standalone (so a member dropped from the group keeps working),
// then builds the new group.
func (e *TunnelExecutor) PutGroup(g catalog.Group) (catalog.Group, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.store()
	if err != nil {
		return g, err
	}
	if _, exists := st.FindGroup(g.Name); exists {
		// Validate the replacement first: a refused edit (typo, missing
		// member, taken port) must leave the working group running.
		check := g
		check.Members = append([]catalog.GroupMember(nil), g.Members...)
		if err := catalog.NormalizeGroup(&check, st.Tunnels, st.Groups); err != nil {
			return g, fmt.Errorf("group %q kept unchanged: %w", g.Name, err)
		}
		if err := tunnel.RemoveGroup(st, g.Name); err != nil {
			return g, fmt.Errorf("replace group %q: %w", g.Name, err)
		}
		if st, err = e.store(); err != nil {
			return g, err
		}
	}
	if err := tunnel.CreateGroup(st, &g); err != nil {
		return g, err
	}
	return g, nil
}

// RemoveGroup drops a group; a group that is already gone is not an error.
func (e *TunnelExecutor) RemoveGroup(name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.store()
	if err != nil {
		return err
	}
	if _, exists := st.FindGroup(name); !exists {
		return nil
	}
	return tunnel.RemoveGroup(st, name)
}

// GroupStatus returns the status the agent's group supervisor publishes.
func (e *TunnelExecutor) GroupStatus(name string) (json.RawMessage, error) {
	if !catalogNameOK(name) {
		return nil, fmt.Errorf("bad group name %q", name)
	}
	b, err := os.ReadFile(tunnel.GroupStatusFile(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("group %q is not running yet (the agent starts it within %s)", name, tunnel.DefaultGroupReconcile)
	}
	if err != nil {
		return nil, err
	}
	if !json.Valid(b) {
		return nil, fmt.Errorf("group %q status is being rewritten; try again", name)
	}
	return b, nil
}

// catalogNameOK accepts names safe to use in a file path (a-z, 0-9, '-').
func catalogNameOK(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
