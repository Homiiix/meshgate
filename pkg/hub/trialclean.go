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

// removeTrialPair removes a test tunnel from both servers and forgets it,
// retrying a transient failure (for example a service that is still
// stopping). What cannot be removed is kept for a later try.
func (h *Hub) removeTrialPair(id string) error {
	if err := h.errInGroup(id); err != nil {
		return err
	}
	defer lockFor(&h.pairMu, id)()
	var err error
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
		h.retireLocked(p, "test tunnel that could not be removed; delete it")
		_ = h.saveLocked()
	}
}

// retireLocked needs the pair's tunnel names recorded: the new name is not
// what the servers know. h.mu is held.
func (h *Hub) retireLocked(p *Pair, why string) {
	p.Name = h.freeNameLocked("trial-old")
	p.State, p.LastError = StateDegraded, why
}

// removeTrialOrphans removes test tunnels (trial names) that a server still
// has but no hub pair records. Tunnels of hub pairs are never touched.
func (h *Hub) removeTrialOrphans(node string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r, err := h.Call(ctx, node, "", control.ActStatus, control.NamePayload{})
	var all []control.TunnelStatus
	if err == nil {
		all, err = decodeResult[[]control.TunnelStatus](r)
	}
	if err != nil {
		return nil // best effort: a later trial or reconnect sweeps again
	}
	// Read after the server's list: a trial records its tunnel before it
	// creates it, so a listed one that is missing here is nobody's.
	tracked := map[string]bool{}
	for _, p := range h.Pairs() {
		tracked[p.Name], tracked[p.IranTunnel], tracked[p.KharejTunnel] = true, true, true
	}
	for _, t := range all {
		if !isTrialPairName(t.Name) || tracked[t.Name] {
			continue
		}
		if err := h.removeOrphan(node, t.Name); err != nil {
			name := node
			if n, ok := h.node(node); ok {
				name = n.Name
			}
			return fmt.Errorf("stopped: test tunnel %s left on %s could not be removed (%v); it holds the test port, so every later method would fail", t.Name, name, err)
		}
	}
	return nil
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

// clearOldTrials removes test tunnels created by older versions or left over
// by an interrupted trial, including node-side orphans with no hub pair.
func (h *Hub) clearOldTrials(iran, kharej string) error {
	for _, old := range h.Pairs() {
		// The pair of one of these servers with a third one may hold the test
		// port as well.
		here := old.Iran == iran || old.Kharej == iran || old.Iran == kharej || old.Kharej == kharej
		if here && (old.Name == trialPairName || isLeftoverTrial(old) || (strings.HasPrefix(old.Name, "trial-old") &&
			(strings.Contains(old.LastError, "test tunnel that could not be removed") ||
				strings.Contains(old.LastError, "left over from an interrupted test")))) {
			_ = h.removeTrialPair(old.ID)
		}
	}
	// Trial names (the legacy fixed one included) are reserved for testing:
	// remove an orphan even when the hub has no record of it.
	return errors.Join(h.removeTrialOrphans(iran), h.removeTrialOrphans(kharej))
}

// isLeftoverTrial: this version's test tunnel, and no trial is working on it.
func isLeftoverTrial(p Pair) bool { return p.Trial && !isTrialPairName(p.Name) }

// Variables for tests.
var (
	trialSweepDelay = 2 * time.Second  // after a server connects
	trialRetryEvery = 15 * time.Second // while something is left, with backoff
)

// reconcileTrials runs while a server is connected. It removes what trials
// left there, without waiting for the other server or for another trial.
func (h *Hub) reconcileTrials(node string, c *conn) {
	wait, swept := trialSweepDelay, false
	for {
		select {
		case <-c.done:
			return
		case <-time.After(wait):
		}
		ok := h.removeLeftovers(node)
		if !swept {
			if err := h.removeTrialOrphans(node); err != nil {
				log.Printf("trial cleanup: %v", err)
				ok = false
			} else {
				swept = true
			}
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
	if h.errInGroup(id) != nil {
		return nil // the owner took it over
	}
	if err := h.beginWork(); err != nil {
		return err
	}
	defer h.endWork()
	defer h.gate.share()()
	defer lockFor(&h.pairMu, id)()
	p, ok := h.Pair(id)
	if !ok || !isLeftoverTrial(p) {
		return nil
	}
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
