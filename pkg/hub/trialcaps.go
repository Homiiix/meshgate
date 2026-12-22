package hub

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"meshgate/pkg/control"
)

// Tests only run between servers that make a test tunnel without replacing
// another one and remove it only if it still is the test's. Each says so
// itself; its version string does not count. What it said holds for that
// session: a server that comes back may be another version, so it is asked
// again before anything is made there.

// errOldServer follows the names of the servers.
var errOldServer = errors.New("the MeshGate there is too old to make and remove test tunnels safely; update your servers with: meshgate-hub server update -all")

var (
	errSilent       = errors.New("did not say what it supports")
	errOtherSession = errors.New("a server reconnected meanwhile")
)

func canTest(caps []string) bool {
	return !slices.ContainsFunc([]string{control.CapTrial2, control.CapRemoveTest, control.CapFreshImport},
		func(c string) bool { return !slices.Contains(caps, c) })
}

// tooOld: the server said in this session that it cannot run tests.
func (c *conn) tooOld() bool {
	ok := c.canTest.Load()
	return ok != nil && !*ok
}

// testConn returns a server's session if the server said in it that it can
// run tests.
func (h *Hub) testConn(ctx context.Context, id string) (*conn, error) {
	var err error
	for range 3 {
		c, cerr := h.connOf(id)
		switch {
		case cerr != nil:
			return nil, cerr
		case c.tooOld():
			return nil, fmt.Errorf("%s: %w", h.nodeName(id), errOldServer)
		case c.canTest.Load() != nil:
			return c, nil
		}
		if _, err = h.askHost(ctx, id); err == nil {
			err = errOtherSession // unless the next round finds the answer
		}
	}
	return nil, fmt.Errorf("%s %w: %v", h.nodeName(id), errSilent, err)
}

// callTest makes one end of a test tunnel, if both servers can run tests and
// are still in the sessions in which they said so when it is its turn. sent is
// false if the server was never asked.
func (h *Hub) callTest(ctx context.Context, limit time.Duration, p Pair, node, action string, payload any) (r control.Report, sent bool, err error) {
	for range 3 {
		said := map[string]*conn{}
		for _, id := range []string{p.Iran, p.Kharej} {
			if said[id], err = h.testConn(ctx, id); err != nil {
				return r, false, err
			}
		}
		r, err = h.callOn(ctx, func(c *conn) error {
			if c != said[node] || h.liveConn(p.Iran) != said[p.Iran] || h.liveConn(p.Kharej) != said[p.Kharej] {
				return errOtherSession
			}
			return nil
		}, limit, node, p.ID, action, payload)
		if !errors.Is(err, errOtherSession) {
			return r, !errors.Is(err, ErrOffline), err
		}
	}
	return r, false, err
}
