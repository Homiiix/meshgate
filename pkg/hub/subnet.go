package hub

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"meshgate/pkg/control"
	"meshgate/pkg/tunnel"
)

// pairSubnetIndex asks both servers which 10.77.N subnets they already use and
// returns the smallest index free on both. If either node is older and does not
// support ActSubnets it returns 0, preserving the old behavior where the Iran
// node picks its own next free index.
func (h *Hub) pairSubnetIndex(ctx context.Context, p Pair) (int, error) {
	iranUsed, okIran, err := h.nodeSubnets(ctx, p.Iran)
	if err != nil {
		return 0, fmt.Errorf("read used subnets from iran server: %w", err)
	}
	kharejUsed, okKharej, err := h.nodeSubnets(ctx, p.Kharej)
	if err != nil {
		return 0, fmt.Errorf("read used subnets from kharej server: %w", err)
	}
	if !okIran || !okKharej {
		return 0, nil
	}
	for i := 1; i <= tunnel.MaxIndex; i++ {
		if !iranUsed[i] && !kharejUsed[i] {
			return i, nil
		}
	}
	return 0, errors.New("no free 10.77 subnet is left on both servers (all 1-250 indexes are used)")
}

func (h *Hub) nodeSubnets(ctx context.Context, nodeID string) (map[int]bool, bool, error) {
	r, err := h.Call(ctx, nodeID, "", control.ActSubnets, nil)
	if err != nil {
		if strings.Contains(err.Error(), "unsupported action") {
			return nil, false, nil
		}
		return nil, false, err
	}
	res, err := decodeResult[control.SubnetsResult](r)
	if err != nil {
		return nil, false, err
	}
	used := make(map[int]bool, len(res.Used))
	for _, n := range res.Used {
		if n > 0 {
			used[n] = true
		}
	}
	return used, true, nil
}
