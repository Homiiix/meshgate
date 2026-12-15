package hub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"meshgate/pkg/control"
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
	h.tmu.Lock()
	defer h.tmu.Unlock()
	if h.trialShut {
		return errHubClosing
	}
	if !h.trialRun.TryLock() {
		return errTrialRunning
	}
	h.trialWG.Add(1)
	return nil
}

func (h *Hub) endTrial() {
	h.trialRun.Unlock()
	h.trialWG.Done()
}

// waitTrial waits up to d for a running trial to finish its cleanup.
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
	// Legacy "trial" tunnels (from older versions or interrupted tests) are
	// also cleared up front.
	h.clearOldTrials(iran, kharej)
	for _, m := range req.Methods {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		start := time.Now()
		r := TrialResult{Method: m}
		p, err := h.putTrialPair(PairSpec{Iran: iran, Kharej: kharej, Method: m, Ports: req.Ports})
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
	}
	return nil
}

// New trial tunnels get a unique short name (MaxNameLen is 10). The legacy
// fixed name "trial" is still reserved and cleaned up, but never reused for
// new attempts.
var trialNameRe = regexp.MustCompile(`^tr-[0-9a-f]{7}$`)

func newTrialPairName() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("tr-%07x", uint32(time.Now().UnixNano())&0x0fffffff)
	}
	return "tr-" + hex.EncodeToString(b[:])[:7]
}

func isTrialPairName(name string) bool {
	return name == trialPairName || trialNameRe.MatchString(name)
}

func (h *Hub) putTrialPair(s PairSpec) (Pair, error) {
	for i := 0; i < 16; i++ {
		s.Name = newTrialPairName()
		p, err := h.PutPair(s)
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
			// orphan would have a fresh unique name and cannot block later
			// trials, and the legacy fixed name is cleared by clearOldTrials.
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
func (h *Hub) clearOldTrials(iran, kharej string) {
	for _, old := range h.Pairs() {
		if old.Name == trialPairName || (strings.HasPrefix(old.Name, "trial-old") &&
			(strings.Contains(old.LastError, "test tunnel that could not be removed") ||
				strings.Contains(old.LastError, "left over from an interrupted test"))) {
			_ = h.removeTrialPair(old.ID)
		}
	}
	// The old fixed name is reserved for testing: remove an orphan even when
	// the hub has no record of it. Check first so servers without a leftover
	// see no unnecessary removal (and removing an absent tunnel is a no-op).
	nodes := []string{iran}
	if kharej != iran {
		nodes = append(nodes, kharej)
	}
	for _, node := range nodes {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		r, err := h.Call(ctx, node, "", control.ActStatus, control.NamePayload{Name: trialPairName})
		var found []control.TunnelStatus
		if err == nil {
			found, err = decodeResult[[]control.TunnelStatus](r)
		}
		cancel()
		if err == nil && len(found) > 0 {
			h.removeTestNames(node, "", trialPairName)
		}
	}
}

// trialInstallBudget bounds creating and starting one method on both servers,
// including a first-time add-on download.
var trialInstallBudget = 3 * time.Minute // a variable for tests

// retireTrialPair renames a test tunnel that could not be removed, so it stays
// visible (it may still run on a server) without blocking the next trial.
func (h *Hub) retireTrialPair(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p, ok := h.st.Pairs[id]; ok && isTrialPairName(p.Name) {
		p.Name = h.freeNameLocked("trial-old")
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
