package hub

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"meshgate/pkg/catalog"
)

// Editing a pair: the owner may change anything - name, Iran or Kharej
// server, method, forwarded ports, profile, backup method. Nodes have no
// in-place "change method/server" operation, so an edit is a rebuild: the old
// tunnels are removed from the servers they actually run on (which may no
// longer be the pair's servers), then the pair is deployed with the new spec.

// checkEdit validates an edit without changing anything.
func (h *Hub) checkEdit(id string, s *PairSpec) (Pair, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.st.Pairs[id]
	if !ok {
		return Pair{}, fmt.Errorf("unknown pair %q", id)
	}
	if activeTrial(*p) {
		return Pair{}, errActiveTrial
	}
	if p.State == StateDeploying {
		return Pair{}, errors.New("this tunnel is being deployed; wait until it finishes")
	}
	if err := h.validate(s, id); err != nil {
		return Pair{}, err
	}
	if isTrialPairName(s.Name) {
		return Pair{}, fmt.Errorf("%q is reserved for the Testing page", s.Name)
	}
	for _, g := range h.st.Groups {
		for _, m := range g.Members {
			if m.Pair != id {
				continue
			}
			if s.Iran != g.Iran {
				return Pair{}, fmt.Errorf("this tunnel is in group %q, which runs on its Iran server; remove it from the group before moving it", g.Name)
			}
			if mm, _ := catalog.LookupMethod(s.Method); !mm.L4() || mm.Addon() {
				return Pair{}, fmt.Errorf("this tunnel is in group %q; group members need a built-in port-forward method, not %s", g.Name, s.Method)
			}
		}
	}
	return *p, nil
}

func sameSpec(a, b PairSpec) bool {
	return a.Name == b.Name && a.Iran == b.Iran && a.Kharej == b.Kharej && a.Method == b.Method &&
		a.Profile == b.Profile && a.BackupMethod == b.BackupMethod && slices.Equal(a.Ports, b.Ports)
}

// EditPair applies a new spec to an existing pair and rebuilds it. If the old
// tunnels cannot be removed, nothing changes and the error says why.
func (h *Hub) EditPair(ctx context.Context, id string, s PairSpec) (Pair, error) {
	unlock := lockFor(&h.pairMu, id)
	old, err := h.checkEdit(id, &s)
	if err != nil {
		unlock()
		return old, err
	}
	if sameSpec(old.PairSpec, s) {
		unlock()
		return old, nil
	}
	// Held until the new tunnel is up, and before the old one goes: no test may
	// begin in between that the new one conflicts with.
	release, err := h.claimWire(ctx, id, s)
	if err != nil {
		q, _ := h.updatePair(id, func(q *Pair) { q.LastError = "edit not applied: " + err.Error() })
		unlock()
		return q, err
	}
	defer release()
	if old.IranTunnel != "" || old.KharejTunnel != "" {
		_, _ = h.updatePair(id, func(q *Pair) { q.State, q.LastError = StateDeploying, "" })
		tctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		errs := h.teardown(tctx, old) // old.Iran/old.Kharej: where they really run
		cancel()
		if len(errs) > 0 {
			q, _ := h.updatePair(id, func(q *Pair) {
				q.State, q.LastError = StateDegraded, fmt.Sprintf("edit not applied: could not remove the current tunnel (%v); it keeps running with the old settings", errors.Join(errs...))
			})
			unlock()
			return q, errors.New(q.LastError)
		}
	}
	_, err = h.updatePair(id, func(q *Pair) {
		q.PairSpec = s
		q.IranTunnel, q.KharejTunnel, q.TestID = "", "", ""
		q.IranTest, q.KharejTest = nil, nil
		q.State, q.LastError = StatePending, ""
		q.Trial = false
	})
	unlock()
	if err != nil {
		return Pair{}, err
	}
	return h.Deploy(ctx, id)
}
