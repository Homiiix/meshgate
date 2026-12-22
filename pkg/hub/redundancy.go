package hub

import (
	"context"
	"fmt"
)

// SetBackupMethod changes a pair's automatic fallback method ("" removes it)
// and redeploys the pair so both servers run the new setup.
func (h *Hub) SetBackupMethod(ctx context.Context, id, backup string) (Pair, error) {
	h.mu.Lock()
	p, ok := h.st.Pairs[id]
	if !ok {
		h.mu.Unlock()
		return Pair{}, fmt.Errorf("unknown pair %q", id)
	}
	if activeTrial(*p) {
		h.mu.Unlock()
		return Pair{}, errActiveTrial
	}
	spec := p.PairSpec
	spec.BackupMethod = backup
	err := h.validate(&spec, id)
	h.mu.Unlock()
	if err != nil {
		return Pair{}, err
	}
	// Nothing is saved while a test is in the way: the pair must not promise a
	// fallback that its servers do not have.
	release, err := h.claimWire(ctx, id, spec)
	if err != nil {
		q, _ := h.updatePair(id, func(q *Pair) { q.LastError = "backup method not changed: " + err.Error() })
		return q, err
	}
	defer release()
	if _, err := h.updatePair(id, func(q *Pair) { q.BackupMethod = spec.BackupMethod }); err != nil {
		return Pair{}, err
	}
	return h.Deploy(ctx, id)
}
