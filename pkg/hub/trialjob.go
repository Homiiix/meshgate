package hub

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/tunnel"
)

// DefaultTrialMethods is the Testing page's shortlist: the methods that most
// often work between Iran and abroad, kernel first (no download), then
// MeshGate's own userspace transports, then add-ons.
var DefaultTrialMethods = []string{
	"gre", "gretap", "vxlan", "geneve", "xfrm-ipsec", "wireguard", "ipip", "eoip",
	"tcp", "tcpmux", "ws", "wss", "udp", "game-kcp", "faketcp", "icmp", "quic-v1", "stealth-tcp",
	"rathole", "frp", "gost", "chisel", "hysteria2", "backpack", "xray", "pingtunnel", "paqet", "udp2raw", "waterwall",
	"backhaul", "backhaul-tcpmux", "backhaul-wss", "backhaul-wssmux", "backhaul-anytls",
	"backhaul-xtcpmux", "backhaul-xwsmux", "backhaul-tun",
}

// allTrialMethods is every active method a plain IPv4 pair can try: methods
// that need an IPv6 underlay or a real TLS site name (SNI) are left out, and
// so are IPv6-only ones (sit, ip6ip6): the test probes the peer over IPv4.
func allTrialMethods() []string {
	var out []string
	for _, m := range catalog.Methods {
		if !m.Legacy && !m.IPv6Underlay && !m.TakesSNI && !tunnel.IPv6Only(m.Name) {
			out = append(out, m.Name)
		}
	}
	return out
}

// trialJob is a trial and what it found so far. h.tmu guards everything but
// plan; slices and pointers in it are replaced, never changed in place.
type trialJob struct {
	plan     *trialPlan
	results  []TrialResult
	notes    []string
	active   [maxTrialWorkers]*TrialActive // by worker
	running  bool
	started  time.Time
	finished time.Time
	err      string
	cancel   context.CancelFunc
}

// TrialActive is a method being worked on. The rates are live during its
// speed test and 0 otherwise.
type TrialActive struct {
	Method   string  `json:"method"`
	Phase    string  `json:"phase"` // setup, probe, waiting, speed or cleanup
	UpMbps   float64 `json:"up_mbps"`
	DownMbps float64 `json:"down_mbps"`
}

// ResultView is one trial result plus what the dashboard explains about it.
type ResultView struct {
	TrialResult
	Family string         `json:"family"`
	Reason string         `json:"reason,omitempty"` // failures: plain-language cause
	Action string         `json:"action,omitempty"` // failures: what to do next
	Advice catalog.Advice `json:"advice"`
}

// Recommendation is the suggested primary method and an independent backup.
type Recommendation struct {
	Primary string `json:"primary,omitempty"`
	Backup  string `json:"backup,omitempty"`
	// BackupBuiltIn: the backup can be set as the primary's automatic
	// fallback; otherwise run it as a second tunnel.
	BackupBuiltIn bool     `json:"backup_builtin"`
	Why           []string `json:"why"`
}

// TrialView is what the dashboard shows of a running or finished trial.
type TrialView struct {
	Running   bool            `json:"running"`
	Iran      string          `json:"iran"`
	Kharej    string          `json:"kharej"`
	IranIP    string          `json:"iran_ip,omitempty"` // chosen addresses; empty: automatic
	KharejIP  string          `json:"kharej_ip,omitempty"`
	Total     int             `json:"total"`
	Current   string          `json:"current,omitempty"` // the first of Active
	Results   []ResultView    `json:"results"`
	Best      string          `json:"best,omitempty"`
	Recommend *Recommendation `json:"recommend,omitempty"`
	Error     string          `json:"error,omitempty"`
	Started   time.Time       `json:"started"`
	Finished  time.Time       `json:"finished,omitempty"`

	// Trials saved by older versions lack these.
	Selection       string        `json:"selection"` // preset name or "custom"
	Mode            string        `json:"mode"`
	Concurrency     int           `json:"concurrency"`
	Partial         bool          `json:"partial"` // only selected methods were compared
	EstimateSeconds int           `json:"estimate_seconds"`
	Notes           []string      `json:"notes"`
	Active          []TrialActive `json:"active"` // by worker
}

var errTrialRunning = errors.New("a trial is already running; stop it first")

// StartTrial runs a trial in the background (one at a time per hub); the
// dashboard follows it through TrialStatus.
func (h *Hub) StartTrial(req TrialRequest) error {
	// Each phase is bounded (install, probe window, removal), so no overall deadline.
	ctx, cancel := context.WithCancel(context.Background())
	j, err := h.openTrial(ctx, req) // one slot, shared with the CLI and admin socket
	if err != nil {
		cancel()
		return err
	}
	j.running, j.cancel = true, cancel
	h.tmu.Lock()
	h.job = j
	h.tmu.Unlock()
	go func() {
		defer h.endTrial() // released only after the result is saved
		defer cancel()
		err := h.runTrial(ctx, j, func(TrialResult) {}) // followed through j
		h.tmu.Lock()
		j.finished = time.Now()
		if err != nil {
			j.err = err.Error()
		}
		snap := viewOf(j)
		snap.Running = false
		h.tmu.Unlock()
		h.saveLastTrial(snap)
		h.tmu.Lock()
		j.running = false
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

// TrialStatus reports the trial started in this hub process (nil if none).
func (h *Hub) TrialStatus() *TrialView {
	h.tmu.Lock()
	defer h.tmu.Unlock()
	if h.job == nil {
		return nil
	}
	return viewOf(h.job)
}

// LastTrials returns the last finished trial per server pair (persisted).
func (h *Hub) LastTrials() map[string]*TrialView {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make(map[string]*TrialView, len(h.st.LastTrials))
	for k, v := range h.st.LastTrials {
		out[k] = v
	}
	return out
}

func trialKey(iran, kharej string) string { return iran + "|" + kharej }

func (h *Hub) saveLastTrial(v *TrialView) {
	if v == nil || len(v.Results) == 0 {
		return // nothing worth keeping (e.g. stopped before the first result)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.st.LastTrials == nil {
		h.st.LastTrials = map[string]*TrialView{}
	}
	k := trialKey(v.Iran, v.Kharej)
	if old := h.st.LastTrials[k]; old != nil && old.Started.After(v.Started) {
		return // a newer trial for this pair is already saved
	}
	h.st.LastTrials[k] = v
	if err := h.saveLocked(); err != nil {
		log.Printf("trial result kept in memory only: saving hub state failed: %v", err)
	}
}

// viewOf builds the dashboard view; the caller holds h.tmu.
func viewOf(j *trialJob) *TrialView {
	p := j.plan
	v := &TrialView{Running: j.running, Iran: p.req.Iran, Kharej: p.req.Kharej, IranIP: p.req.IranIP, KharejIP: p.req.KharejIP, Total: len(p.req.Methods),
		Error: j.err, Started: j.started, Finished: j.finished,
		Selection: p.selection, Mode: p.req.Mode, Concurrency: p.concurrency, Partial: p.partial(), EstimateSeconds: p.seconds,
		Notes: j.notes, Active: []TrialActive{}, Results: []ResultView{}}
	for _, r := range j.results {
		rv := ResultView{TrialResult: r, Advice: catalog.AdviceFor(r.Method)}
		if m, ok := catalog.LookupMethod(r.Method); ok {
			rv.Family = string(m.Family)
		}
		if !r.OK {
			rv.Reason, rv.Action = catalog.ExplainFailure(r.Method, r.Error)
		}
		v.Results = append(v.Results, rv)
	}
	for _, a := range j.active {
		if a != nil {
			v.Active = append(v.Active, *a)
		}
	}
	if len(v.Active) > 0 {
		v.Current = v.Active[0].Method
	}
	ranked := RankTrial(j.results)
	if len(ranked) > 0 {
		v.Best = ranked[0].Method
		v.Recommend = recommend(ranked)
		if v.Partial {
			v.Recommend.Why = append(v.Recommend.Why, "partial test: only selected methods were compared")
		}
	}
	return v
}

// RankTrial returns the working methods, best first: methods at or above
// SlowMbps, then ones whose speed could not be measured, then slow ones;
// within each, lowest loss, then highest speed (weaker direction), then
// lowest RTT, then name (so ties are stable).
func RankTrial(rs []TrialResult) []TrialResult {
	var ok []TrialResult
	for _, r := range rs {
		if r.OK {
			ok = append(ok, r)
		}
	}
	class := func(r TrialResult) int {
		switch {
		case r.Speed == nil || !r.Speed.Measured:
			return 1
		case r.Speed.Slow:
			return 2
		}
		return 0
	}
	sort.SliceStable(ok, func(i, j int) bool {
		if a, b := class(ok[i]), class(ok[j]); a != b {
			return a < b
		}
		if ok[i].Loss != ok[j].Loss {
			return ok[i].Loss < ok[j].Loss
		}
		if a, b := ok[i].Speed.minMbps(), ok[j].Speed.minMbps(); a != b {
			return a > b
		}
		if ok[i].RTTms != ok[j].RTTms {
			return ok[i].RTTms < ok[j].RTTms
		}
		return ok[i].Method < ok[j].Method
	})
	return ok
}

// showRate formats a rate for people.
func showRate(mbps float64) string {
	if mbps >= 1000 {
		return fmt.Sprintf("%.2f Gbps", mbps/1000)
	}
	return fmt.Sprintf("%.0f Mbps", mbps)
}

// recommend picks the best method and a backup from a different family (so
// one filter rarely takes out both), preferring an encrypted backup when the
// primary is not encrypted.
func recommend(ranked []TrialResult) *Recommendation {
	p := ranked[0]
	pm, _ := catalog.LookupMethod(p.Method)
	pa := catalog.AdviceFor(p.Method)
	rec := &Recommendation{Primary: p.Method}
	switch s := p.Speed; {
	case s != nil && s.Measured && !s.Slow:
		rec.Why = append(rec.Why, fmt.Sprintf("%s ranked first: at least %d Mbps both ways (↑ %s / ↓ %s), then lowest loss and latency (%.0f%% loss, %.1f ms).", p.Method, SlowMbps, showRate(s.UpMbps), showRate(s.DownMbps), p.Loss, p.RTTms))
	case s != nil && s.Slow:
		rec.Why = append(rec.Why, fmt.Sprintf("%s ranked first, but every working method is below %d Mbps on this path (%s: ↑ %s / ↓ %s). Expect slow transfers.", p.Method, SlowMbps, p.Method, showRate(s.UpMbps), showRate(s.DownMbps)))
	default:
		rec.Why = append(rec.Why, fmt.Sprintf("%s ranked first: lowest loss, then lowest latency (%.0f%% loss, %.1f ms).", p.Method, p.Loss, p.RTTms))
	}
	limited := func(r TrialResult) {
		if s := r.Speed; s != nil && s.HostLimited {
			rec.Why = append(rec.Why, fmt.Sprintf("%s may be faster than measured: limited by test host: %s", r.Method, s.HostLimitReason))
		}
	}
	limited(p)
	var pick *TrialResult
	for i := range ranked[1:] {
		r := &ranked[i+1]
		rm, _ := catalog.LookupMethod(r.Method)
		if rm.Family == pm.Family {
			continue
		}
		if pick == nil {
			pick = r
		}
		if !pa.Encrypted && catalog.AdviceFor(r.Method).Encrypted {
			pick = r
			break
		}
		if pa.Encrypted {
			break
		}
	}
	if pick == nil {
		rec.Why = append(rec.Why, "No working method from a different family, so there is no independent backup on this path.")
		return rec
	}
	limited(*pick)
	rec.Backup = pick.Method
	rec.BackupBuiltIn = catalog.BackupCompatible(p.Method, pick.Method)
	bm, _ := catalog.LookupMethod(pick.Method)
	rec.Why = append(rec.Why, fmt.Sprintf("%s is a different kind of tunnel (%s vs %s), so a filter that blocks one is unlikely to block both.", pick.Method, bm.Family, pm.Family))
	if !pa.Encrypted && catalog.AdviceFor(pick.Method).Encrypted {
		rec.Why = append(rec.Why, fmt.Sprintf("%s does not encrypt; %s does, so the backup also covers sensitive traffic.", p.Method, pick.Method))
	}
	if rec.BackupBuiltIn {
		rec.Why = append(rec.Why, fmt.Sprintf("Set %s as the automatic backup method of the %s tunnel.", pick.Method, p.Method))
	} else {
		rec.Why = append(rec.Why, fmt.Sprintf("%s works differently from %s, so run it as a second tunnel on other ports.", pick.Method, p.Method))
	}
	return rec
}
