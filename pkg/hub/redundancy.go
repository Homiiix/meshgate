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
	spec := p.PairSpec
	spec.BackupMethod = backup
	if err := h.validate(&spec, id); err != nil {
		h.mu.Unlock()
		return Pair{}, err
	}
	p.BackupMethod = spec.BackupMethod
	err := h.saveLocked()
	h.mu.Unlock()
	if err != nil {
		return Pair{}, err
	}
	return h.Deploy(ctx, id)
}
