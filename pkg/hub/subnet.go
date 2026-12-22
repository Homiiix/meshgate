package hub

import (
	"context"
	"maps"
	"strings"
	"sync"

	"meshgate/pkg/control"
	"meshgate/pkg/tunnel"
)

// freeSubnet returns the smallest 10.77.N index that is unused in every set.
func freeSubnet(used ...map[int]bool) int {
	for i := 1; i <= tunnel.MaxIndex; i++ {
		free := true
		for _, set := range used {
			if set[i] {
				free = false
				break
			}
		}
		if free {
			return i
		}
	}
	return 0
}

// isSubnetConflict reports whether a node error says the chosen 10.77 subnet
// (or its derived remote address) is already in use, so another candidate
// index can be tried. Port/name failures are not retried.
func isSubnetConflict(msg string) bool {
	if strings.Contains(msg, "subnet index ") && strings.Contains(msg, "is already used by tunnel ") {
		return true
	}
	if strings.Contains(msg, "remote tunnel address ") && strings.Contains(msg, "change subnet index to ") {
		return true
	}
	return strings.Contains(msg, "10.77.") && strings.Contains(msg, "is already used on this server by another interface")
}

// subnetReservations are the indexes of test tunnels being set up, by server.
type subnetReservations struct {
	mu   sync.Mutex
	held map[string]map[int]bool
}

func (r *subnetReservations) of(node string) map[int]bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.held[node])
}

func (r *subnetReservations) hold(index int, nodes ...string) (release func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range nodes {
		if r.held == nil {
			r.held = map[string]map[int]bool{}
		}
		if r.held[n] == nil {
			r.held[n] = map[int]bool{}
		}
		r.held[n][index] = true
	}
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, n := range nodes {
			delete(r.held[n], index)
		}
	}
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
