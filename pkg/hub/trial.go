package hub

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"meshgate/pkg/control"
)

// TrialResult is one method's outcome in a trial run.
type TrialResult struct {
	Method   string   `json:"method"`
	OK       bool     `json:"ok"`
	RTTms    float64  `json:"rtt_ms"`              // always sent: the dashboard formats it
	Loss     float64  `json:"loss_pct"`            // always sent, 0 included
	JitterMs *float64 `json:"jitter_ms,omitempty"` // nil = not measured
	MTU      int      `json:"mtu,omitempty"`       // path MTU inside the tunnel, bytes
	Seconds  float64  `json:"seconds"`
	Error    string   `json:"error,omitempty"`
	Leftover bool     `json:"leftover,omitempty"` // removal failed; the hub retries, the owner sees the pair
	// Speed: throughput through a working tunnel; nil when the method did not
	// work.
	Speed *SpeedCheck `json:"speed,omitempty"`
	// Deep mode measures the best methods twice. Confirmed: the rates are the
	// mean of two full measurements. Unstable: those differ by over 20%.
	Confirmed bool `json:"confirmed,omitempty"`
	Unstable  bool `json:"unstable,omitempty"`
}

// TrialRequest picks two servers (by node id or name) and the methods to try:
// Methods, else Preset, else Scope, else the shortlist.
type TrialRequest struct {
	Iran    string   `json:"iran"`
	Kharej  string   `json:"kharej"`
	Methods []string `json:"methods"`
	Preset  string   `json:"preset,omitempty"` // see trialPresetNames
	Scope   string   `json:"scope,omitempty"`  // "all" or "shortlist" (before presets)
	Mode    string   `json:"mode,omitempty"`   // "quick" (default) or "deep"
	// Concurrency is how many methods are set up at once: 1 to 4, 0 = by the
	// servers' size. Speed is always measured one method at a time.
	Concurrency int      `json:"concurrency,omitempty"`
	Ports       []string `json:"ports,omitempty"`
	// PerTry is how long a running tunnel gets to answer (default 15 s).
	// Installing (first-time tool downloads) has its own, longer budget.
	PerTry int `json:"per_try_seconds,omitempty"`
	// IranIP and KharejIP keep the test tunnels to these addresses, as in
	// PairSpec.
	IranIP   string `json:"iran_ip,omitempty"`
	KharejIP string `json:"kharej_ip,omitempty"`
}

// Trial deploys, tests and removes each requested method between two servers
// and reports each result through emit, one at a time, as soon as it is final.
// It is the measurement half of picking the best method.
// Only one trial runs per hub, whichever entry point started it.
func (h *Hub) Trial(ctx context.Context, req TrialRequest, emit func(TrialResult)) error {
	j, err := h.openTrial(ctx, req)
	if err != nil {
		return err
	}
	defer h.endTrial()
	return h.runTrial(ctx, j, emit)
}

// openTrial checks a request, takes the single trial slot and plans the run.
// Nothing changes when it fails. The caller ends the trial with endTrial.
func (h *Hub) openTrial(ctx context.Context, req TrialRequest) (*trialJob, error) {
	p, err := h.checkTrial(req)
	if err != nil {
		return nil, err
	}
	if err := h.beginTrial(); err != nil {
		return nil, err
	}
	h.hostMu.Lock() // asked anew, not what an estimate was told
	delete(h.hosts, p.req.Iran)
	delete(h.hosts, p.req.Kharej)
	h.hostMu.Unlock()
	if err := h.fitTrial(ctx, p); err != nil {
		h.endTrial()
		return nil, err
	}
	return &trialJob{plan: p, notes: p.notes, started: time.Now()}, nil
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

// shuttingDown reports whether Close has begun.
func (h *Hub) shuttingDown() bool {
	h.tmu.Lock()
	defer h.tmu.Unlock()
	return h.trialShut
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

// probeTrial is testWithin for a test tunnel: the servers retry a probe on
// their own, both are asked at the same time, and each until it has one good
// answer.
func (h *Hub) probeTrial(ctx context.Context, id string, plan *trialPlan) (Pair, error) {
	p, ok := h.Pair(id)
	if !ok {
		return Pair{}, fmt.Errorf("unknown pair %q", id)
	}
	deadline := time.Now().Add(plan.window)
	ctx, cancel := context.WithTimeout(ctx, plan.window+2*time.Second)
	defer cancel()
	ask := func(node, name string) (res control.TestResult, err error) {
		for answered := false; ; {
			ms := min(max(time.Until(deadline).Milliseconds(), 1), 60000)
			payload := control.TestPayload{Name: name, Mode: plan.req.Mode, TimeoutMS: int(ms)}
			r, cerr := h.Call(ctx, node, id, control.ActTest, payload)
			var t control.TestResult
			if cerr == nil {
				t, cerr = decodeResult[control.TestResult](r)
			}
			if cerr != nil && ctx.Err() != nil && answered {
				return res, err // the window closed: keep the server's own last answer
			}
			res, err, answered = t, cerr, true
			left := time.Until(deadline)
			if err == nil && res.OK || left <= 0 || ctx.Err() != nil {
				return res, err
			}
			select {
			case <-ctx.Done():
			case <-time.After(min(left, time.Second)):
			}
		}
	}
	var kt control.TestResult
	var kErr error
	kharej := make(chan struct{})
	go func() { defer close(kharej); kt, kErr = ask(p.Kharej, p.KharejTunnel) }()
	// Kharej gets a head start: its test starts what Iran's probe talks to.
	select {
	case <-kharej:
	case <-time.After(100 * time.Millisecond):
	}
	it, iErr := ask(p.Iran, p.IranTunnel)
	<-kharej
	return h.recordTest(id, it, kt, iErr, kErr)
}

// trialInstallBudget bounds creating and starting one method on both servers,
// including a first-time add-on download.
var trialInstallBudget = 3 * time.Minute // a variable for tests

// reconnectWait is how long a test or a restored edit waits for a server that
// lost its hub connection (a variable for tests).
var reconnectWait = 60 * time.Second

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
