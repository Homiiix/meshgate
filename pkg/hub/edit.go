package hub

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"meshgate/pkg/catalog"
)

// Editing a pair: the owner may change anything - name, Iran or Kharej
// server, method, forwarded ports, profile, backup method. Nodes have no
// in-place "change method/server" operation, so an edit is a rebuild: the old
// tunnels are removed from the servers they actually run on (which may no
// longer be the pair's servers), then the pair is deployed with the new spec.
// What can be checked is checked before anything is removed, and when the new
// settings do not work a tunnel that did is set up again.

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
	if sameSpec(p.PairSpec, *s) {
		return *p, nil
	}
	if err := h.portTakenLocked(id, *s); err != nil {
		return Pair{}, err
	}
	need := []string{s.Iran, s.Kharej}
	if p.IranTunnel != "" {
		need = append(need, p.Iran)
	}
	if p.KharejTunnel != "" {
		need = append(need, p.Kharej)
	}
	if off := h.offlineNamesLocked(need...); off != "" {
		return Pair{}, fmt.Errorf("%s, so nothing was changed; try again once every server of this tunnel is connected", off)
	}
	return *p, nil
}

// portTakenLocked refuses a forwarded port that another tunnel of this hub
// already holds on the same Iran server, by the rule the server itself uses.
// A group member gave its ports up to the group, so it holds none.
func (h *Hub) portTakenLocked(id string, s PairSpec) error {
	listen := func(port string) string { return strings.TrimSpace(strings.SplitN(port, "=", 2)[0]) }
	holds := func(o *Pair) []string {
		if o.HeldPort != 0 {
			return []string{strconv.Itoa(o.HeldPort)}
		}
		return o.Ports
	}
	grouped := map[string]bool{}
	for _, g := range h.st.Groups {
		for _, m := range g.Members {
			grouped[m.Pair] = true
		}
	}
	// id itself may be a member: it is set up with its own ports before the
	// group takes them again, so they must be free for it too.
	bind := h.iranBindLocked(s)
	for _, o := range h.st.Pairs {
		if o.ID == id || o.Iran != s.Iran || o.IranTunnel == "" || grouped[o.ID] {
			continue
		}
		if bind != "" && o.IranBind != "" && bind != o.IranBind {
			continue // the same port on another address
		}
		for _, a := range s.Ports {
			for _, b := range holds(o) {
				if listen(a) == listen(b) {
					return fmt.Errorf("port %s is already forwarded by tunnel %q on that server"+untouched, listen(a), o.Name)
				}
			}
		}
	}
	return nil
}

func sameSpec(a, b PairSpec) bool {
	return a.Name == b.Name && a.Iran == b.Iran && a.Kharej == b.Kharej && a.Method == b.Method &&
		a.Profile == b.Profile && a.BackupMethod == b.BackupMethod &&
		a.IranIP == b.IranIP && a.KharejIP == b.KharejIP && a.PortIP == b.PortIP && slices.Equal(a.Ports, b.Ports)
}

// untouched ends the message of a change that was refused up front.
const untouched = ", so nothing was changed"

// editNotApplied starts the message of an edit that was undone.
const editNotApplied = "edit not applied: "

// restoreLimit bounds putting the old tunnel back. It has its own time: the
// edit has often just used up all of its own.
const restoreLimit = 5 * time.Minute

// EditPair applies a new spec to an existing pair and rebuilds it. If that
// fails, a tunnel that worked before is set up again with its old settings and
// the error says why the edit was not applied.
func (h *Hub) EditPair(ctx context.Context, id string, s PairSpec) (Pair, error) {
	if err := h.beginEdit(); err != nil {
		p, _ := h.Pair(id)
		return p, err
	}
	defer h.trialWG.Done()
	p, rebuilt, err := h.editPair(ctx, id, s)
	if rebuilt && p.IranTunnel != "" {
		// A fresh Iran tunnel has its own ports again.
		gctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		h.reapplyGroupFor(gctx, id)
	}
	return p, err
}

func (h *Hub) editPair(ctx context.Context, id string, s PairSpec) (p Pair, rebuilt bool, err error) {
	// Held to the end: nothing may change the pair between the failed attempt
	// and the restore.
	defer lockFor(&h.pairMu, id)()
	if h.shuttingDown() { // while this edit waited for its turn
		p, _ := h.Pair(id)
		return p, false, errHubClosing
	}
	old, err := h.checkEdit(id, &s)
	if err != nil || sameSpec(old.PairSpec, s) {
		return old, false, err
	}
	leftover := old.Trial || isOldLeftover(old)
	gone := h.methodGone(old)
	// Held until the edit or its restore has ended, and claimed before the old
	// tunnel goes: no test may begin in between that either one conflicts with.
	claims := []PairSpec{s}
	if !leftover && (old.IranTunnel != "" || old.KharejTunnel != "") {
		claims = append(claims, old.PairSpec)
	}
	for _, c := range claims {
		release, err := h.claimWire(ctx, id, c)
		if err != nil {
			err = fmt.Errorf(editNotApplied+"%w", err)
			q, _ := h.updatePair(id, func(q *Pair) { q.LastError = err.Error() })
			return q, false, err
		}
		defer release()
	}
	// That may have taken minutes.
	old, err = h.checkEdit(id, &s)
	if err == nil && s.choosesIPs() {
		_, err = h.chosenIPs(ctx, s) // before the running tunnel goes
	}
	if err != nil {
		err = fmt.Errorf(editNotApplied+"%w", err)
		q, _ := h.updatePair(id, func(q *Pair) { q.LastError = err.Error() })
		return q, false, err
	}
	if old.IranTunnel != "" || old.KharejTunnel != "" {
		_, _ = h.updatePair(id, func(q *Pair) { q.State, q.LastError = StateDeploying, "" })
		tctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		errs := h.teardown(tctx, old) // old.Iran/old.Kharej: where they really run
		cancel()
		if len(errs) > 0 {
			err := fmt.Errorf("could not remove the current tunnel (%w)", errors.Join(errs...))
			q, _ := h.Pair(id)
			untouched := q.IranTunnel == old.IranTunnel && q.KharejTunnel == old.KharejTunnel
			if untouched || leftover || gone { // a leftover keeps its identity for the next try
				what := "it was left as it is, with the old settings"
				if !untouched {
					what = "one server still has it; try again"
				}
				err = fmt.Errorf(editNotApplied+"%w; %s", err, what)
				q, _ = h.updatePair(id, func(q *Pair) { q.State, q.LastError = StateDegraded, err.Error() })
				return q, false, err
			}
			p, err = h.restorePair(ctx, old, err)
			return p, true, err
		}
	}
	if _, err = h.updatePair(id, func(q *Pair) {
		q.PairSpec = s
		q.IranTunnel, q.KharejTunnel, q.TestID = "", "", ""
		q.IranTest, q.KharejTest, q.Speed = nil, nil, nil
		q.State, q.LastError = StatePending, ""
		q.Trial = false
	}); err != nil {
		return Pair{}, true, err
	}
	p, err = h.deployLocked(ctx, id, 0, defaultTestWindow)
	if err != nil && !gone && worthRestoring(old, p, err) {
		p, err = h.restorePair(ctx, old, err)
	}
	return p, true, err
}

// methodGone: a server of the pair has a version without the pair's method, so
// its tunnel does not run and cannot be set up again.
func (h *Hub) methodGone(p Pair) bool {
	if !catalog.RemovedMethod(p.Method) {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, id := range []string{p.Iran, p.Kharej} {
		if n := h.st.Nodes[id]; n != nil && atLeast(n.Software, [3]int{2, 14, 0}) {
			return true
		}
	}
	return false
}

// worthRestoring decides whether a failed edit goes back to the old settings:
// yes when the new tunnel could not be set up, or when it provably passes no
// traffic and the old one did. A tunnel the owner had stopped, one that was
// never complete, or the leftover of a test, is no loss; and a test that could
// not run proves nothing.
func worthRestoring(old, now Pair, err error) bool {
	if old.IranTunnel == "" || old.KharejTunnel == "" || old.State == StateStopped || old.Trial || isOldLeftover(old) {
		return false
	}
	if errors.Is(err, errProbeFailed) {
		return old.State == StateHealthy
	}
	return now.State == StateFailed
}

// restorePair puts a pair back on its old settings after a failed edit. The
// caller holds the pair's lock.
func (h *Hub) restorePair(ctx context.Context, old Pair, cause error) (Pair, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreLimit)
	defer cancel()
	giveUp := func(why error) (Pair, error) {
		return h.fail(old.ID, fmt.Errorf(editNotApplied+"%w; the previous tunnel could not be restored: %v; press Redeploy to try again", cause, why))
	}
	online := func(ids ...string) error {
		if !h.waitOnline(ctx, ids...) {
			if off := h.offlineNames(ids...); off != "" {
				return errors.New(off)
			}
			return errors.New("no time left")
		}
		return nil
	}
	cur, ok := h.Pair(old.ID)
	if !ok {
		return Pair{}, cause
	}
	// What the attempt left on a server the old settings do not use must go
	// first: the pair can only record tunnels on its own two servers.
	if (cur.IranTunnel != "" && cur.Iran != old.Iran) || (cur.KharejTunnel != "" && cur.Kharej != old.Kharej) {
		if err := online(cur.Iran, cur.Kharej); err != nil {
			return giveUp(err)
		}
		if errs := h.teardown(ctx, cur); len(errs) > 0 {
			return giveUp(errors.Join(errs...))
		}
	}
	if err := h.resetSpec(old); err != nil {
		return giveUp(err)
	}
	if err := online(old.Iran, old.Kharej); err != nil {
		return giveUp(err)
	}
	// What is left does not work, neither the tunnel of the edit nor a half of
	// the old one. Without it the deploy has nothing to protect, so the hub's
	// own checks cannot stand in the way: the servers decide.
	if left, ok := h.Pair(old.ID); ok {
		if errs := h.teardown(ctx, left); len(errs) > 0 {
			return giveUp(fmt.Errorf("what was left of it could not be removed: %w", errors.Join(errs...)))
		}
	}
	p, err := h.deployLocked(ctx, old.ID, 0, defaultTestWindow)
	switch {
	case err == nil:
		err = fmt.Errorf(editNotApplied+"%w; the previous settings are running again", cause)
	case p.State != StateDegraded || errors.Is(err, errNotRedeployed):
		return giveUp(err)
	default:
		err = fmt.Errorf(editNotApplied+"%w; the previous settings are back, but: %v", cause, err)
	}
	p, _ = h.updatePair(old.ID, func(q *Pair) { q.LastError = err.Error() })
	return p, err
}

// resetSpec gives a pair its old settings back.
func (h *Hub) resetSpec(old Pair) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.st.Pairs[old.ID]
	if !ok {
		return fmt.Errorf("unknown pair %q", old.ID)
	}
	for _, o := range h.st.Pairs {
		if o.ID != old.ID && o.Name == old.Name {
			return fmt.Errorf("a new tunnel took the name %q", old.Name)
		}
	}
	p.PairSpec, p.Speed = old.PairSpec, old.Speed
	return h.saveLocked()
}
