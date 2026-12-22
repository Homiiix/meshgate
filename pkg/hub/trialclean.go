package hub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"meshgate/pkg/control"
)

// Test tunnels never outlive their trial if the hub can help it. Each one is
// recorded as a pair before it is created. A trial removes its own; what it
// could not remove (a server went away, the hub died) stays recorded under
// another name and is removed when the server is back.

// New trial tunnels get a unique 8-character name: with lane and carrier
// suffixes (xgre-ip's "-x.N") its interfaces still fit Linux's 15 characters.
// The legacy fixed name "trial" and the older 7-digit names are still
// recognised and cleaned up, but never created.
var trialNameRe = regexp.MustCompile(`^tr-([0-9a-f]{5}|[0-9a-f]{7})$`)

// trialPairName is the name every test tunnel had in old versions.
const trialPairName = "trial"

func newTrialPairName() string {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("tr-%05x", uint32(time.Now().UnixNano())&0xfffff)
	}
	return "tr-" + hex.EncodeToString(b[:])[:5]
}

func isTrialPairName(name string) bool {
	return name == trialPairName || trialNameRe.MatchString(name)
}

// putTrialPair records a test tunnel, or says why it may not be made now.
func (h *Hub) putTrialPair(s PairSpec) (Pair, error) {
	for i := 0; i < 16; i++ {
		s.Name = newTrialPairName()
		p, err := h.addPair(s, true)
		if err == nil {
			return p, nil
		}
		if !strings.Contains(err.Error(), "already exists") {
			return Pair{}, err
		}
	}
	return Pair{}, errors.New("could not reserve a name for the test tunnel")
}

// A pair with the trial mark is in one of two states. Active: a worker of the
// running trial created it and will remove it; nobody else may change it, and
// it never becomes active again once it is not. Leftover: the trial is over;
// the hub removes it unless the owner takes it over, which clears the mark.

func activeTrial(p Pair) bool { return p.Trial && isTrialPairName(p.Name) }

func isLeftoverTrial(p Pair) bool { return p.Trial && !isTrialPairName(p.Name) }

const (
	whyNotRemoved  = "test tunnel that could not be removed"
	whyInterrupted = "left over from an interrupted test"
)

// isOldLeftover: a test tunnel recorded by a version without the trial mark.
func isOldLeftover(p Pair) bool {
	return !p.Trial && (p.Name == trialPairName || strings.HasPrefix(p.Name, "trial-old") &&
		(strings.Contains(p.LastError, whyNotRemoved) || strings.Contains(p.LastError, whyInterrupted)))
}

var errActiveTrial = errors.New("this tunnel belongs to a running test, which removes it when it is done; stop the test or wait for it")

// refuseActive returns errActiveTrial for a tunnel that is being tested.
func (h *Hub) refuseActive(id string) error {
	if p, ok := h.Pair(id); ok && activeTrial(p) {
		return errActiveTrial
	}
	return nil
}

// beginCleanup confirms, right before a test tunnel is removed, that it is
// still one: since the caller chose it the owner may have edited or deployed
// it, or put it in a group. Until end no group can take it. The caller holds
// the pair lock, which keeps out everything else.
func (h *Hub) beginCleanup(id string) (p Pair, end func(), ok bool, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	q := h.st.Pairs[id]
	if q == nil || !q.Trial && !isOldLeftover(*q) {
		return Pair{}, nil, false, nil
	}
	for _, g := range h.st.Groups {
		for _, m := range g.Members {
			if m.Pair == id {
				return Pair{}, nil, false, nil
			}
		}
	}
	// An active one was only made because no such tunnel is up, and deploys that
	// would change that wait for it.
	if !activeTrial(*q) {
		if name := stripsIPsec(q.Method, h.wireUsersLocked(id, q.Iran, q.Kharej)); name != "" {
			return Pair{}, nil, false, fmt.Errorf("removing %s would also remove the encryption of your tunnel %q; delete it yourself and deploy %q again", q.Name, name, name)
		}
	}
	h.clearing[id] = true
	return *q, func() { h.mu.Lock(); delete(h.clearing, id); h.mu.Unlock() }, true, nil
}

// removeTrialPair removes a test tunnel from both servers and forgets it,
// retrying a transient failure (for example a service that is still
// stopping). What cannot be removed is kept for a later try; what is the
// owner's by now is left alone.
func (h *Hub) removeTrialPair(id string) error {
	defer lockFor(&h.pairMu, id)()
	_, end, ok, err := h.beginCleanup(id)
	if !ok {
		return err
	}
	defer end()
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 350 * time.Millisecond)
		}
		p, ok := h.Pair(id)
		if !ok {
			return nil
		}
		if err = h.rollback(id, p.Iran, p.IranTunnel, p.Kharej, p.KharejTunnel); err == nil {
			return h.forgetPair(id)
		}
	}
	h.retireTrialPair(id)
	return err
}

func (h *Hub) forgetPair(id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.st.Pairs, id)
	return h.saveLocked()
}

// retireTrialPair renames a test tunnel that could not be removed, so it stays
// visible (it may still run on a server) without blocking the next trial.
func (h *Hub) retireTrialPair(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p, ok := h.st.Pairs[id]; ok && isTrialPairName(p.Name) {
		h.retireLocked(p, whyNotRemoved)
		_ = h.saveLocked()
	}
}

// retireLocked needs the pair's tunnel names recorded: the new name is not
// what the servers know. h.mu is held.
func (h *Hub) retireLocked(p *Pair, why string) {
	p.Name = h.freeNameLocked("trial-old")
	p.State, p.LastError = StateDegraded, why+"; delete it"
}

// clearOldTrials removes, before a trial, the test tunnels an earlier one left
// on its servers. The notes tell what is still there: methods it conflicts
// with are then refused one by one.
func (h *Hub) clearOldTrials(ctx context.Context, iran, kharej string) (notes []string, err error) {
	if err := h.waitTrialNodes(ctx, iran, kharej); err != nil {
		return nil, err
	}
	for _, old := range h.Pairs() {
		// The pair of one of these servers with a third one may hold the test
		// port as well.
		sides := 0
		for _, n := range []string{old.Iran, old.Kharej} {
			if n == iran || n == kharej {
				sides++
			}
		}
		if sides == 0 || !isLeftoverTrial(old) && !isOldLeftover(old) {
			continue
		}
		if err := h.removeTrialPair(old.ID); err != nil && sides == 2 {
			notes = append(notes, fmt.Sprintf("A test tunnel (%s) of an earlier test could not be removed: %v. Methods that conflict with it are not tried.", old.Method, err))
		}
	}
	return notes, errors.Join(h.removeTrialOrphans(ctx, iran), h.removeTrialOrphans(ctx, kharej))
}

// removeTrialOrphans removes test tunnels that a server still has but no hub
// pair records. Trial names, the legacy fixed one included, are reserved for
// testing, and the owner just asked for a test: the name is enough here.
func (h *Hub) removeTrialOrphans(ctx context.Context, node string) error {
	all, err := h.untracked(ctx, node)
	if err != nil {
		return fmt.Errorf("stopped: %s did not list its tunnels (%w), so test tunnels left there could disturb this test; run it again", h.nodeName(node), err)
	}
	for _, t := range all {
		if !isTrialPairName(t.Name) {
			continue
		}
		if h.orphanStripsIPsec(node, t, all) != "" {
			continue // conflicting methods are refused, see serverRefuses
		}
		if err := h.removeOrphan(node, t.Name); err != nil {
			return fmt.Errorf("stopped: test tunnel %s left on %s could not be removed (%v); it holds the test port, so every later method would fail", t.Name, h.nodeName(node), err)
		}
	}
	return nil
}

// orphanStripsIPsec is stripsIPsec for a tunnel that only its server knows.
func (h *Hub) orphanStripsIPsec(node string, t control.TunnelStatus, local []control.TunnelStatus) string {
	var others []wireUser
	for _, o := range local {
		if o.Name != t.Name {
			others = append(others, wireUser{name: o.Name, methods: methodsOf(o.Method, o.BackupMethod), test: isTrialPairName(o.Name)})
		}
	}
	h.mu.Lock()
	for id := range h.st.Nodes { // its far end may be any server
		if id != node {
			others = append(others, h.wireUsersLocked("", node, id)...)
		}
	}
	h.mu.Unlock()
	return stripsIPsec(t.Method, others)
}

func (h *Hub) removeOrphan(node, name string) error {
	if err := h.beginWork(); err != nil {
		return err
	}
	defer h.endWork()
	defer h.gate.share()()
	ctx, cancel := context.WithTimeout(context.Background(), removeTurnWait+rollbackBudget)
	defer cancel()
	_, err := h.callWithin(ctx, rollbackBudget, node, "", control.ActRemove, control.NamePayload{Name: name})
	return err
}

// Variables for tests.
var (
	trialSweepDelay = 2 * time.Second  // after a server connects
	trialRetryEvery = 15 * time.Second // while something is left, with backoff
)

// reconcileTrials runs while a server is connected. It removes what trials
// left there, without waiting for the other server or for another trial.
func (h *Hub) reconcileTrials(node string, c *conn) {
	wait := trialSweepDelay
	for {
		select {
		case <-c.done:
			return
		case <-time.After(wait):
		}
		ok := h.removeLeftovers(node)
		if err := h.removeLostTests(node, c.since); err != nil {
			log.Printf("trial cleanup: %v", err)
			ok = false
		}
		if wait = min(2*wait, 5*time.Minute); ok || wait < trialRetryEvery {
			wait = trialRetryEvery
		}
	}
}

// removeLeftovers removes this server's side of every leftover test tunnel.
func (h *Hub) removeLeftovers(node string) (ok bool) {
	ok = true
	for _, p := range h.Pairs() {
		if isLeftoverTrial(p) && (p.Iran == node || p.Kharej == node) {
			if err := h.removeLeftover(p.ID, node); err != nil {
				log.Printf("trial cleanup: %s: %v", p.Name, err)
				ok = false
			}
		}
	}
	return ok
}

func (h *Hub) removeLeftover(id, node string) error {
	if err := h.beginWork(); err != nil {
		return err
	}
	defer h.endWork()
	defer h.gate.share()()
	defer lockFor(&h.pairMu, id)()
	p, end, ok, err := h.beginCleanup(id)
	if !ok {
		return err
	}
	defer end()
	iran, kharej := p.IranTunnel, p.KharejTunnel
	if p.Iran != node {
		iran = ""
	}
	if p.Kharej != node {
		kharej = ""
	}
	if err := h.rollback(id, p.Iran, iran, p.Kharej, kharej); err != nil {
		return err
	}
	if p, ok = h.Pair(id); ok && p.IranTunnel == "" && p.KharejTunnel == "" {
		return h.forgetPair(id)
	}
	return nil
}

// A server that lost its connection may still finish creating a test tunnel
// after the hub removed it and forgot the pair. The names given to test tunnels
// are therefore kept, by server, until that server listed its tunnels on a
// later connection. A name alone proves nothing: "trial" can be the owner's.

const (
	lateCreate   = 10 * time.Minute   // no create is still running after this
	testNameKeep = 7 * 24 * time.Hour // for servers that never reconnect
)

func testNameKey(node, tunnel string) string { return node + "/" + tunnel }

// noteTestLocked records the name of a new test tunnel. h.mu is held.
func (h *Hub) noteTestLocked(p *Pair) {
	if h.st.TestNames == nil {
		h.st.TestNames = map[string]time.Time{}
	}
	now := time.Now()
	for k, at := range h.st.TestNames {
		if now.Sub(at) > testNameKeep {
			delete(h.st.TestNames, k)
		}
	}
	h.st.TestNames[testNameKey(p.Iran, p.Name)] = now
	h.st.TestNames[testNameKey(p.Kharej, kharejTunnelName(p.Name))] = now
}

// removeLostTests removes test tunnels of the hub that no pair records
// anymore. Only those from before the connection began can be lost.
func (h *Hub) removeLostTests(node string, since time.Time) error {
	names := map[string]time.Time{}
	h.mu.Lock()
	for k, at := range h.st.TestNames {
		if name, ok := strings.CutPrefix(k, node+"/"); ok && at.Before(since) {
			names[name] = at
		}
	}
	h.mu.Unlock()
	if len(names) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	release := h.gate.share()
	all, err := h.untracked(ctx, node)
	release()
	if err != nil {
		return fmt.Errorf("%s did not list its tunnels: %w", h.nodeName(node), err)
	}
	var errs []error
	for _, t := range all {
		if _, ours := names[t.Name]; !ours {
			continue
		}
		delete(names, t.Name) // keep it recorded until it is seen gone
		if other := h.orphanStripsIPsec(node, t, all); other != "" {
			errs = append(errs, fmt.Errorf("%s on %s: removing it would also remove the encryption of %q", t.Name, h.nodeName(node), other))
		} else if err := h.removeOrphan(node, t.Name); err != nil {
			errs = append(errs, fmt.Errorf("%s on %s: %w", t.Name, h.nodeName(node), err))
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	gone := false
	for name, at := range names {
		if time.Since(at) > lateCreate {
			delete(h.st.TestNames, testNameKey(node, name))
			gone = true
		}
	}
	if gone {
		errs = append(errs, h.saveLocked())
	}
	return errors.Join(errs...)
}
