package hub

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// TrialResult is one method's outcome in a trial run.
type TrialResult struct {
	Method   string  `json:"method"`
	OK       bool    `json:"ok"`
	RTTms    float64 `json:"rtt_ms,omitempty"`
	Loss     float64 `json:"loss_pct,omitempty"`
	Seconds  float64 `json:"seconds"`
	Error    string  `json:"error,omitempty"`
	Leftover bool    `json:"leftover,omitempty"` // removal failed; pair kept for the owner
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
func (h *Hub) Trial(ctx context.Context, req TrialRequest, emit func(TrialResult)) error {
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
	for _, m := range req.Methods {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		start := time.Now()
		r := TrialResult{Method: m}
		p, err := h.PutPair(PairSpec{Name: "trial", Iran: iran, Kharej: kharej, Method: m, Ports: req.Ports})
		if err != nil {
			r.Error = err.Error()
			r.Seconds = time.Since(start).Seconds()
			emit(r)
			continue
		}
		tctx, cancel := context.WithTimeout(ctx, trialInstallBudget+window)
		got, derr := h.deployWithin(tctx, p.ID, window)
		cancel()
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
		rctx, rcancel := context.WithTimeout(context.Background(), 60*time.Second)
		if err := h.ForceRemovePair(rctx, p.ID); err != nil {
			r.Leftover = true
			r.Error = strings.TrimSpace(r.Error + "; removal failed: " + err.Error())
		}
		rcancel()
		r.Seconds = time.Since(start).Seconds()
		emit(r)
	}
	return nil
}

// trialInstallBudget bounds creating and starting one method on both servers,
// including a first-time add-on download.
const trialInstallBudget = 3 * time.Minute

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
