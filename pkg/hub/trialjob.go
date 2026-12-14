package hub

import (
	"context"
	"errors"
	"sort"
	"time"
)

// DefaultTrialMethods is the dashboard's "find best method" shortlist: the
// methods that most often work between Iran and abroad, kernel first (no
// download), then userspace and add-ons.
var DefaultTrialMethods = []string{
	"gre", "gretap", "vxlan", "geneve", "xfrm-ipsec", "wireguard", "ipip", "eoip",
	"tcp", "tcpmux", "ws", "wss", "udp", "game-kcp", "faketcp", "icmp", "quic-v1", "stealth-tcp",
	"rathole", "frp", "gost", "chisel", "hysteria2", "backpack", "xray", "pingtunnel", "paqet", "udp2raw", "waterwall",
}

type trialJob struct {
	req     TrialRequest
	results []TrialResult
	running bool
	started time.Time
	err     string
	cancel  context.CancelFunc
}

// TrialView is what the dashboard shows of the current or last trial.
type TrialView struct {
	Running bool          `json:"running"`
	Iran    string        `json:"iran"`
	Kharej  string        `json:"kharej"`
	Total   int           `json:"total"`
	Current string        `json:"current,omitempty"`
	Results []TrialResult `json:"results"`
	Best    string        `json:"best,omitempty"`
	Error   string        `json:"error,omitempty"`
	Started time.Time     `json:"started"`
}

var errTrialRunning = errors.New("a trial is already running; stop it first")

// StartTrial runs a trial in the background (one at a time per hub); the
// dashboard follows it through TrialStatus.
func (h *Hub) StartTrial(req TrialRequest) error {
	if len(req.Methods) == 0 {
		req.Methods = DefaultTrialMethods
	}
	iran, err := h.resolveNode(req.Iran)
	if err != nil {
		return err
	}
	kharej, err := h.resolveNode(req.Kharej)
	if err != nil {
		return err
	}
	if iran == kharej {
		return errors.New("pick two different servers")
	}
	req.Iran, req.Kharej = iran, kharej
	h.tmu.Lock()
	defer h.tmu.Unlock()
	if h.job != nil && h.job.running {
		return errTrialRunning
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(len(req.Methods))*(trialInstallBudget+time.Minute))
	j := &trialJob{req: req, running: true, started: time.Now(), cancel: cancel}
	h.job = j
	go func() {
		defer cancel()
		err := h.Trial(ctx, req, func(r TrialResult) {
			h.tmu.Lock()
			j.results = append(j.results, r)
			h.tmu.Unlock()
		})
		h.tmu.Lock()
		j.running = false
		if err != nil {
			j.err = err.Error()
		}
		h.tmu.Unlock()
	}()
	return nil
}

// StopTrial cancels a running trial; the method in progress is still removed.
func (h *Hub) StopTrial() {
	h.tmu.Lock()
	defer h.tmu.Unlock()
	if h.job != nil && h.job.running {
		h.job.cancel()
	}
}

// TrialStatus reports the current or last trial (nil if none ran).
func (h *Hub) TrialStatus() *TrialView {
	h.tmu.Lock()
	defer h.tmu.Unlock()
	j := h.job
	if j == nil {
		return nil
	}
	v := &TrialView{Running: j.running, Iran: j.req.Iran, Kharej: j.req.Kharej, Total: len(j.req.Methods),
		Results: append([]TrialResult(nil), j.results...), Error: j.err, Started: j.started}
	if j.running && len(j.results) < len(j.req.Methods) {
		v.Current = j.req.Methods[len(j.results)]
	}
	if best := RankTrial(v.Results); len(best) > 0 {
		v.Best = best[0].Method
	}
	return v
}

// RankTrial returns the working methods, best first: lowest loss, then RTT.
func RankTrial(rs []TrialResult) []TrialResult {
	var ok []TrialResult
	for _, r := range rs {
		if r.OK {
			ok = append(ok, r)
		}
	}
	sort.SliceStable(ok, func(i, j int) bool {
		if ok[i].Loss != ok[j].Loss {
			return ok[i].Loss < ok[j].Loss
		}
		return ok[i].RTTms < ok[j].RTTms
	})
	return ok
}
