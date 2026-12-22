package hub

import (
	"context"
	"fmt"
)

// SetBackupMethod changes a pair's automatic fallback method ("" removes it)
// and redeploys the pair so both servers run the new setup. It is an edit, with
// the same checks and the same way back.
func (h *Hub) SetBackupMethod(ctx context.Context, id, backup string) (Pair, error) {
	p, ok := h.Pair(id)
	if !ok {
		return Pair{}, fmt.Errorf("unknown pair %q", id)
	}
	spec := p.PairSpec
	spec.BackupMethod = backup
	return h.EditPair(ctx, id, spec)
}
