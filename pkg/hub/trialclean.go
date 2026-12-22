package hub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"regexp"
	"slices"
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
// recognised, but never created. A name alone never allows a removal.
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
	// An active one was only made because no such tunnel of the hub is up, and
	// deploys that would change that wait for it. Tunnels made on a server are
	// checked there, see removeTest.
	if !activeTrial(*q) {
		if name := stripsIPsec(q.Method, h.wireUsersLocked(id, q.Iran, q.Kharej)); name != "" {
			return Pair{}, nil, false, fmt.Errorf("removing %s would also remove the encryption of your tunnel %q; it is removed once that tunnel is gone or uses another method", q.Name, name)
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
		h.noteLeft(id, err)
		return err
	}
	defer end()
	for attempt := 0; attempt < 3 && !errors.Is(err, errUnproven); attempt++ {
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
	h.noteLeft(id, err)
	return err
}

// noteLeft shows on a leftover why it is still there.
func (h *Hub) noteLeft(id string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.st.Pairs[id]
	if err == nil || p == nil || !isLeftoverTrial(*p) && !isOldLeftover(*p) {
		return
	}
	what, _, _ := strings.Cut(p.LastError, "; ") // whyNotRemoved or whyInterrupted
	if s := what + "; " + err.Error(); s != p.LastError {
		p.LastError = s
		_ = h.saveLocked()
	}
}

// errUnproven: nothing shows that a tunnel with the name of a test tunnel is
// the one a test made. Only the owner can decide.
var errUnproven = errors.New("the hub cannot prove that this tunnel is the one its test made, so it does not remove it on its own; delete it if you do not need it")

// testTunnel is one server's end of a test tunnel.
type testTunnel struct {
	name, method string
	id           string // control.TestID; empty if unknown
	pair         string // id of its pair, if there is one
	peer         string // the other server; empty if unknown
	byOwner      bool   // the owner asked for the removal, so it needs no proof
}

func testOf(p Pair, node, name string) testTunnel {
	t := testTunnel{name: name, method: p.Method, id: p.TestID, pair: p.ID, peer: p.Kharej}
	if node == p.Kharej {
		t.peer = p.Iran
	}
	return t
}

// removeTest removes a test tunnel from a server. Success means that the
// server has it no more; kept: another tunnel has its name and is left alone.
// While a tunnel would lose its encryption with it nothing is removed, whether
// the hub knows that tunnel or not. The server checks both itself, in one step
// with the removal.
func (h *Hub) removeTest(ctx context.Context, limit time.Duration, node string, t testTunnel) (kept bool, err error) {
	if t.id == "" && !t.byOwner {
		return false, errUnproven
	}
	r, err := h.callWithin(ctx, limit, node, t.pair, control.ActRemoveTest, control.RemoveTestPayload{Name: t.name, ID: t.id, Method: t.method})
	if err == nil {
		res, err := decodeResult[control.RemoveTestResult](r)
		if res.Kept != "" {
			log.Printf("trial cleanup: %s on %s is not the test tunnel and stays: %s", t.name, h.nodeName(node), res.Kept)
		}
		return res.Kept != "", err
	}
	if !strings.HasPrefix(r.Error, "unsupported action") {
		return false, err
	}
	return h.removeTestLegacy(ctx, limit, node, t)
}

// removeTestLegacy is removeTest for a server that cannot check. It answered
// in turn, so no create of this tunnel is still running there. That a tunnel
// is the test's is only believed while the test runs that was told so.
func (h *Hub) removeTestLegacy(ctx context.Context, limit time.Duration, node string, t testTunnel) (kept bool, err error) {
	p, _ := h.Pair(t.pair) // now: the answer to the create may just have come
	made, known := p.iranMade, p.iranKnown
	if node == p.Kharej {
		made, known = p.kharejMade, p.kharejKnown
	}
	if known && !made {
		return true, nil // refused: what has the name was there before
	}
	all, err := h.listTunnels(ctx, node)
	if err != nil {
		return false, fmt.Errorf("%s was not removed, because the server did not list its tunnels: %w", t.name, err)
	}
	i := slices.IndexFunc(all, func(o control.TunnelStatus) bool { return o.Name == t.name })
	if i < 0 {
		return false, nil
	}
	if t.method != "" && all[i].Method != t.method {
		return true, nil
	}
	if other := h.losesIPsec(node, t.peer, all[i], all); other != "" {
		return false, fmt.Errorf("removing %q would or could also remove the encryption of the tunnel %q", t.name, other)
	}
	if !t.byOwner && !made {
		return false, errUnproven
	}
	_, err = h.callWithin(ctx, limit, node, t.pair, control.ActRemove, control.NamePayload{Name: t.name})
	return false, err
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
	p.iranMade, p.kharejMade, p.iranKnown, p.kharejKnown = false, false, false, false // the test is over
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
	for _, node := range []string{iran, kharej} {
		more, err := h.clearLostTests(ctx, node)
		if err != nil {
			return notes, err
		}
		notes = append(notes, more...)
	}
	return notes, nil
}

// clearLostTests removes test tunnels of this hub that a server still has but
// no pair records. Others that are only named like one stay: the name proves
// nothing, a server's own panel accepts it. The notes tell about both.
func (h *Hub) clearLostTests(ctx context.Context, node string) (notes []string, err error) {
	all, err := h.untracked(ctx, node)
	if err != nil {
		return nil, fmt.Errorf("stopped: %s did not list its tunnels (%w), so test tunnels left there could disturb this test; run it again", h.nodeName(node), err)
	}
	var unknown []string
	for _, t := range all {
		if !isTrialPairName(t.Name) {
			continue
		}
		if rec, ours := h.testRecord(node, t.Name); ours {
			kept, err := h.removeLost(node, t.Name, rec)
			if err == nil && !kept {
				continue
			}
			if err != nil && !errors.Is(err, errUnproven) {
				notes = append(notes, fmt.Sprintf("A test tunnel (%s, %s) of an earlier test is still on %s: %v. Methods that conflict with it are not tried.", t.Name, t.Method, h.nodeName(node), err))
				continue
			}
		}
		unknown = append(unknown, fmt.Sprintf("%q (%s)", t.Name, t.Method))
	}
	if len(unknown) > 0 {
		notes = append(notes, fmt.Sprintf("%s has tunnels that are named like test tunnels, but the hub cannot prove that it made them: %s. They were left alone; delete them on that server if you do not need them.", h.nodeName(node), strings.Join(unknown, ", ")))
	}
	return notes, nil
}

func (h *Hub) removeLost(node, name string, rec testRec) (kept bool, err error) {
	if err := h.beginWork(); err != nil {
		return false, err
	}
	defer h.endWork()
	defer h.gate.share()()
	ctx, cancel := context.WithTimeout(context.Background(), removeTurnWait+rollbackBudget)
	defer cancel()
	kept, err = h.removeTest(ctx, rollbackBudget, node, testTunnel{name: name, method: rec.Method, id: rec.ID})
	if kept {
		h.mu.Lock()
		delete(h.st.Tests, testNameKey(node, name)) // ours is not there
		h.mu.Unlock()
	}
	return kept, err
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
		h.noteLeft(id, err)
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
		h.noteLeft(id, err)
		return err
	}
	if p, ok = h.Pair(id); ok && p.IranTunnel == "" && p.KharejTunnel == "" {
		return h.forgetPair(id)
	}
	return nil
}

// A server that lost its connection may still finish creating a test tunnel
// after the hub removed it and forgot the pair. What identifies a test tunnel
// is therefore kept, by server and name, until that server listed its tunnels
// on a later connection. The name alone proves nothing: "trial" can be the
// owner's.

// testRec is a test tunnel that a server may still have.
type testRec struct {
	At     time.Time `json:"at"`
	ID     string    `json:"id"` // control.TestID
	Method string    `json:"method"`
}

const (
	lateCreate   = 10 * time.Minute   // no create is still running after this
	testNameKeep = 7 * 24 * time.Hour // for servers that never reconnect
)

func testNameKey(node, tunnel string) string { return node + "/" + tunnel }

// noteTestLocked records a new test tunnel, unless an earlier one with this
// name may still be on a server. h.mu is held.
func (h *Hub) noteTestLocked(p *Pair) bool {
	if h.st.Tests == nil {
		h.st.Tests = map[string]testRec{}
	}
	now := time.Now()
	for k, rec := range h.st.Tests {
		if now.Sub(rec.At) > testNameKeep {
			delete(h.st.Tests, k)
		}
	}
	iran, kharej := testNameKey(p.Iran, p.Name), testNameKey(p.Kharej, kharejTunnelName(p.Name))
	if h.st.Tests[iran].ID != "" || h.st.Tests[kharej].ID != "" {
		return false
	}
	rec := testRec{At: now, ID: p.TestID, Method: p.Method}
	h.st.Tests[iran], h.st.Tests[kharej] = rec, rec
	return true
}

// forgetTestLocked: a test tunnel is the owner's from now on. h.mu is held.
func (h *Hub) forgetTestLocked(id string) {
	for k, rec := range h.st.Tests {
		if rec.ID == id {
			delete(h.st.Tests, k)
		}
	}
}

func (h *Hub) testRecord(node, tunnel string) (testRec, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, ok := h.st.Tests[testNameKey(node, tunnel)]
	return rec, ok
}

// removeLostTests removes test tunnels of the hub that no pair records
// anymore. Only those from before the connection began can be lost.
func (h *Hub) removeLostTests(node string, since time.Time) error {
	recs := map[string]testRec{}
	h.mu.Lock()
	for k, rec := range h.st.Tests {
		if name, ok := strings.CutPrefix(k, node+"/"); ok && rec.At.Before(since) {
			recs[name] = rec
		}
	}
	h.mu.Unlock()
	if len(recs) == 0 {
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
		rec, ours := recs[t.Name]
		if !ours {
			continue
		}
		delete(recs, t.Name) // keep it recorded until it is seen gone
		if _, err := h.removeLost(node, t.Name, rec); err != nil {
			errs = append(errs, fmt.Errorf("%s on %s: %w", t.Name, h.nodeName(node), err))
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	gone := false
	for name, rec := range recs {
		if time.Since(rec.At) > lateCreate {
			delete(h.st.Tests, testNameKey(node, name))
			gone = true
		}
	}
	if gone {
		errs = append(errs, h.saveLocked())
	}
	return errors.Join(errs...)
}
