package hub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/lazyre"
)

// TrialResult is one method's outcome in a trial run.
type TrialResult struct {
	Method   string  `json:"method"`
	OK       bool    `json:"ok"`
	RTTms    float64 `json:"rtt_ms"`   // always sent: the dashboard formats it
	Loss     float64 `json:"loss_pct"` // always sent, 0 included
	Seconds  float64 `json:"seconds"`
	Error    string  `json:"error,omitempty"`
	Leftover bool    `json:"leftover,omitempty"` // removal failed; pair kept for the owner
	// Speed: 100 MiB up and down through a working tunnel; nil when the
	// method did not work.
	Speed *SpeedCheck `json:"speed,omitempty"`
}

// TrialRequest picks two servers (by node id or name) and the methods to try.
type TrialRequest struct {
	Iran    string   `json:"iran"`
	Kharej  string   `json:"kharej"`
	Methods []string `json:"methods"`
	Scope   string   `json:"scope,omitempty"` // "all" or the default shortlist
	Ports   []string `json:"ports,omitempty"`
	// PerTry is how long a running tunnel gets to answer (default 15 s).
	// Installing (first-time tool downloads) has its own, longer budget.
	PerTry int `json:"per_try_seconds,omitempty"`
}

// Trial deploys, tests and removes each method in turn between two servers,
// one at a time (all named "trial": tunnel names are capped at 10 chars), and reports each result through emit as soon as it is known.
// It is the measurement half of picking the best method.
// Only one trial runs per hub, whichever entry point started it.
func (h *Hub) Trial(ctx context.Context, req TrialRequest, emit func(TrialResult)) error {
	if err := h.beginTrial(); err != nil {
		return err
	}
	defer h.endTrial()
	return h.runTrial(ctx, req, emit)
}

var errHubClosing = errors.New("the hub is shutting down")

// beginTrial takes the single trial slot, unless the hub is closing. The
// WaitGroup is joined under tmu, so once Close has set trialShut no trial can
// start and Close's wait covers every trial that did.
func (h *Hub) beginTrial() error {
	// A trial creates and removes tunnels: a move waits for it, and none
	// starts while a move pauses changes.
	if err := h.beginWork(); err != nil {
		return err
	}
	h.tmu.Lock()
	defer h.tmu.Unlock()
	if h.trialShut {
		h.endWork()
		return errHubClosing
	}
	if !h.trialRun.TryLock() {
		h.endWork()
		return errTrialRunning
	}
	h.trialWG.Add(1)
	return nil
}

func (h *Hub) endTrial() {
	h.trialRun.Unlock()
	h.trialWG.Done()
	h.endWork()
}

// beginEdit registers a running edit, so that Close waits until the tunnel is
// up again, with the new settings or the old ones. Pair with trialWG.Done.
func (h *Hub) beginEdit() error {
	h.tmu.Lock()
	defer h.tmu.Unlock()
	if h.trialShut {
		return errHubClosing
	}
	h.trialWG.Add(1)
	return nil
}

// waitTrial waits up to d for running edits and for a trial's cleanup.
func (h *Hub) waitTrial(d time.Duration) {
	done := make(chan struct{})
	go func() { h.trialWG.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
	}
}

func (h *Hub) runTrial(ctx context.Context, req TrialRequest, emit func(TrialResult)) error {
	// Close ends every trial, whatever context its caller passed.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if h.trialStop != nil {
		defer context.AfterFunc(h.trialStop, cancel)()
	}
	iran, err := h.resolveNode(req.Iran)
	if err != nil {
		return err
	}
	kharej, err := h.resolveNode(req.Kharej)
	if err != nil {
		return err
	}
	window := time.Duration(req.PerTry) * time.Second
	if window <= 0 {
		window = 15 * time.Second
	}
	// Each trial attempt uses a fresh short name, so a delayed removal can
	// never make the following methods fail with "tunnel name already exists".
	// Test tunnels left by older versions or interrupted tests are cleared up
	// front: they forward the same test port, so one left running fails every
	// method with "port ... is already forwarded".
	if err := h.clearOldTrials(iran, kharej); err != nil {
		return err
	}
	for _, m := range req.Methods {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		start := time.Now()
		r := TrialResult{Method: m}
		// Engine-carried methods are measured at the HYPER profile: every
		// method gets the same strong engine tuning, so the comparison is
		// fair, and the trial is not cut short by an AUTO boost restarting
		// the engine in the middle of its own speed test. Kernel methods
		// keep AUTO: they have no engine tiers, and HYPER would switch
		// their direct carrier on and measure a different data path.
		profile := ""
		if spec, ok := catalog.LookupMethod(m); ok && spec.Userspace {
			profile = catalog.ProfileHyper
		}
		p, err := h.putTrialPair(PairSpec{Iran: iran, Kharej: kharej, Method: m, Ports: req.Ports, Profile: profile})
		if err != nil {
			r.Error = err.Error()
			r.Seconds = time.Since(start).Seconds()
			emit(r)
			continue
		}
		got, derr := h.deployWithin(ctx, p.ID, trialInstallBudget, window)
		switch {
		case derr != nil:
			r.Error = derr.Error()
		case got.State != StateHealthy:
			r.Error = got.State + ": " + got.LastError
		default:
			r.OK = true
		}
		if t := got.IranTest; t != nil {
			r.RTTms, r.Loss = t.RTTms, t.Loss
			if !t.OK && r.Error == "" {
				r.OK, r.Error = false, "test: "+t.Detail
			}
		}
		if r.OK && ctx.Err() == nil {
			r.Speed = h.measureSpeed(ctx, got)
		}
		// A server whose hub connection dropped reconnects within seconds;
		// wait for it, so the removal reaches it and later methods are not
		// failed as "offline".
		werr := h.waitTrialNodes(ctx, iran, kharej)
		// A real removal on both servers, not ForceRemovePair (which only
		// forgets the pair in the hub when a server refuses).
		rerr := h.removeTrialPair(p.ID)
		if rerr != nil {
			// Stop: the owner must see what is left. The next trial uses a new
			// tunnel name, so this leftover cannot block it.
			r.OK, r.Leftover = false, true
			r.Error = strings.TrimSpace(r.Error + "; could not remove the test tunnel: " + rerr.Error())
			r.Seconds = time.Since(start).Seconds()
			emit(r)
			return fmt.Errorf("stopped: the test tunnel for %s could not be removed (%v); remove it on the Tunnels page", m, rerr)
		}
		r.Seconds = time.Since(start).Seconds()
		emit(r)
		if werr != nil {
			return werr
		}
		// A failed method may have left a test tunnel the hub never heard
		// of (a create whose answer was lost when the connection dropped).
		if !r.OK {
			if err := h.removeTrialOrphans(iran, kharej); err != nil {
				return err
			}
		}
	}
	return nil
}

// waitTrialNodes waits up to reconnectWait for every server to be connected
// to the hub.
func (h *Hub) waitTrialNodes(ctx context.Context, ids ...string) error {
	if h.waitOnline(ctx, ids...) {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	name := "a server"
	if off := h.firstOffline(ids); off != "" {
		name = off
		if n, ok := h.node(off); ok {
			name = n.Name
		}
	}
	return fmt.Errorf("stopped: %s is offline (its connection to the hub dropped and it did not reconnect within %s); run the test again once it is online", name, reconnectWait)
}

// waitOnline waits up to reconnectWait for every server to be connected. A
// server whose connection dropped usually reconnects within seconds.
func (h *Hub) waitOnline(ctx context.Context, ids ...string) bool {
	deadline := time.Now().Add(reconnectWait)
	for h.firstOffline(ids) != "" {
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(250 * time.Millisecond):
		}
	}
	return true
}

// offlineNames names the servers that are not connected ("a is offline",
// "a and b are offline"), or returns "" when all are.
func (h *Hub) offlineNames(ids ...string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.offlineNamesLocked(ids...)
}

func (h *Hub) offlineNamesLocked(ids ...string) string {
	var names []string
	for _, id := range ids {
		n, ok := h.st.Nodes[id]
		if ok && h.firstOffline([]string{id}) != "" && !slices.Contains(names, n.Name) {
			names = append(names, n.Name)
		}
	}
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0] + " is offline"
	}
	return strings.Join(names, " and ") + " are offline"
}

func (h *Hub) firstOffline(ids []string) string {
	h.cmu.Lock()
	defer h.cmu.Unlock()
	for _, id := range ids {
		if h.conns[id] == nil {
			return id
		}
	}
	return ""
}

// removeTrialOrphans removes test tunnels that a server still has but no hub
// pair records. It goes by name alone, so it takes only names the hub
// generates: a tunnel called "trial", the fixed test name of old versions, may
// be one the owner made on the server.
func (h *Hub) removeTrialOrphans(nodes ...string) error {
	tracked := map[string]bool{}
	for _, p := range h.Pairs() {
		tracked[p.Name], tracked[p.IranTunnel], tracked[p.KharejTunnel] = true, true, true
	}
	for _, node := range nodes {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		r, err := h.Call(ctx, node, "", control.ActStatus, control.NamePayload{})
		var all []control.TunnelStatus
		if err == nil {
			all, err = decodeResult[[]control.TunnelStatus](r)
		}
		cancel()
		if err != nil {
			continue // best effort: a later failure sweeps again
		}
		for _, t := range all {
			if !trialNameRe.MatchString(t.Name) || tracked[t.Name] {
				continue
			}
			if errs := h.removeTestNames(node, "", t.Name); len(errs) > 0 {
				name := node
				if n, ok := h.node(node); ok {
					name = n.Name
				}
				return fmt.Errorf("stopped: test tunnel %s left on %s could not be removed (%v); it holds the test port, so every later method would fail", t.Name, name, errors.Join(errs...))
			}
		}
	}
	return nil
}

// New trial tunnels get a unique 8-character name: with lane and carrier
// suffixes (xgre-ip's "-x.N") its interfaces still fit Linux's 15 characters.
// The older 7-digit names are still recognised and cleaned up, but never
// created; so is the legacy fixed name "trial" where a hub pair records it.
var trialNameRe = lazyre.New(`^tr-([0-9a-f]{5}|[0-9a-f]{7})$`)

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
		p, err := h.putPair(s)
		if err == nil {
			return p, nil
		}
		if !strings.Contains(err.Error(), "already exists") {
			return Pair{}, err
		}
	}
	return Pair{}, errors.New("could not reserve a name for the test tunnel")
}

// removeTrialPair removes a trial pair, retrying a transient removal failure
// (for example a tunnel service that is still stopping).
func (h *Hub) removeTrialPair(id string) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 350 * time.Millisecond)
		}
		p, ok := h.Pair(id)
		if !ok {
			return nil
		}
		if p.IranTunnel != "" || p.KharejTunnel != "" {
			rctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			err = h.RemovePair(rctx, id)
			cancel()
		} else {
			// A timed-out deploy's rollback already removed both sides when
			// the pair recorded no tunnel names. Forget the pair; a late
			// orphan would have a fresh unique name, which the next trial's
			// removeTrialOrphans clears.
			err = h.ForceRemovePair(context.Background(), id)
		}
		if err == nil {
			return nil
		}
	}
	h.retireTrialPair(id)
	return err
}

func (h *Hub) removeTestNames(iran, kharej, name string) []error {
	nodes := []string{iran}
	if kharej != "" && kharej != iran {
		nodes = append(nodes, kharej)
	}
	var errs []error
	for _, node := range nodes {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		_, err := h.Call(ctx, node, "", control.ActRemove, control.NamePayload{Name: name})
		cancel()
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// clearOldTrials removes test tunnels created by older versions or left over
// by an interrupted trial, including node-side orphans with no hub pair.
func (h *Hub) clearOldTrials(iran, kharej string) error {
	for _, old := range h.Pairs() {
		if !isLeftoverTrial(old) {
			continue
		}
		err := h.removeTrialPair(old.ID)
		left, ok := h.Pair(old.ID)
		if err == nil || !ok {
			continue
		}
		// It blocks this test only where it still runs: a leftover on some
		// other server, or one whose half here is gone, does not.
		for node, name := range map[string]string{left.Iran: left.IranTunnel, left.Kharej: left.KharejTunnel} {
			if name == "" || (node != iran && node != kharej) {
				continue
			}
			server := node
			if n, ok := h.node(node); ok {
				server = n.Name
			}
			return fmt.Errorf("stopped: test tunnel %s left on %s could not be removed (%v); it holds the test port, so every method would fail", name, server, err)
		}
	}
	// Trial names (the legacy fixed one included) are reserved for testing:
	// remove an orphan even when the hub has no record of it.
	return h.removeTrialOrphans(iran, kharej)
}

// isLeftoverTrial recognises a test tunnel that an earlier test could not
// remove, by the tunnel it still has on a server: the error text changes with
// every attempt. A "trial-old" pair the owner made has no such tunnel.
func isLeftoverTrial(p Pair) bool {
	if p.Name == trialPairName {
		return true
	}
	return strings.HasPrefix(p.Name, "trial-old") &&
		(isTrialPairName(p.IranTunnel) || isTrialPairName(p.KharejTunnel) ||
			strings.Contains(p.LastError, "test tunnel that could not be removed") ||
			strings.Contains(p.LastError, "left over from an interrupted test"))
}

// trialInstallBudget bounds creating and starting one method on both servers,
// including a first-time add-on download.
var trialInstallBudget = 3 * time.Minute // a variable for tests

// reconnectWait is how long a test or a restored edit waits for a server that
// lost its hub connection (a variable for tests).
var reconnectWait = 60 * time.Second

// retireTrialPair renames a test tunnel that could not be removed, so it stays
// visible (it may still run on a server) without blocking the next trial.
func (h *Hub) retireTrialPair(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.st.Pairs[id]
	if !ok {
		return
	}
	if isTrialPairName(p.Name) {
		p.Name = h.freeNameLocked("trial-old")
	}
	if isLeftoverTrial(*p) {
		p.State, p.LastError = StateDegraded, "test tunnel that could not be removed; delete it"
		_ = h.saveLocked()
	}
}

// trialPairName names every test tunnel (tunnel names are capped at 10 chars).
const trialPairName = "trial"

func (h *Hub) resolveNode(s string) (string, error) {
	var hits []string
	for _, n := range h.Nodes() {
		if n.ID == s {
			return n.ID, nil
		}
		if strings.EqualFold(n.Name, s) || n.Address == s {
			hits = append(hits, n.ID)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		return "", fmt.Errorf("no server named %q", s)
	}
	return "", fmt.Errorf("%q matches %d servers; use the address or id", s, len(hits))
}
