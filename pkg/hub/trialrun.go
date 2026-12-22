package hub

import (
	"context"
	"fmt"
	"log"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
)

// trialRun carries out one planned trial. Several workers set up and probe
// tunnels at once; the gate makes every speed test wait until nothing else is
// going on. A method keeps its conflict class and its port until its tunnel is
// removed from both servers.
type trialRun struct {
	h    *Hub
	ctx  context.Context
	plan *trialPlan
	job  *trialJob

	emitMu sync.Mutex
	emit   func(TrialResult)

	portMu sync.Mutex
	ports  map[int]bool // forwarded by a worker now, or refused by a server
}

// runTrial runs an opened trial and reports each final result through emit.
func (h *Hub) runTrial(ctx context.Context, j *trialJob, emit func(TrialResult)) error {
	// Close ends every trial, whatever context its caller passed.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if h.trialStop != nil {
		defer context.AfterFunc(h.trialStop, cancel)()
	}
	// Test tunnels left by older versions or interrupted tests are cleared up
	// front: one left running could hold a test port or collide on the wire.
	if err := h.clearOldTrials(j.plan.req.Iran, j.plan.req.Kharej); err != nil {
		return err
	}
	r := &trialRun{h: h, ctx: ctx, plan: j.plan, job: j, emit: emit, ports: map[int]bool{}}
	confirm := j.plan.settings.Confirm
	if confirm > 0 {
		r.emit = func(TrialResult) {} // not final before the second pass
	}
	err := r.pass(1, j.plan.req.Methods, j.plan.concurrency)
	if confirm > 0 {
		if err == nil {
			err = r.confirm(confirm)
		}
		h.tmu.Lock()
		final := slices.Clone(j.results)
		h.tmu.Unlock()
		for _, res := range final {
			emit(res)
		}
	}
	return err
}

// confirm measures the n best methods again; their results become the mean of
// both measurements.
func (r *trialRun) confirm(n int) error {
	r.h.tmu.Lock()
	ranked := RankTrial(r.job.results)
	r.h.tmu.Unlock()
	var best []string
	for _, res := range ranked {
		if res.Speed != nil && res.Speed.Measured && len(best) < n {
			best = append(best, res.Method)
		}
	}
	return r.pass(2, best, min(r.plan.concurrency, len(best)))
}

type trialOutcome struct {
	slot int
	cut  bool  // canceled before the method was fully measured
	stop error // why no other method may start
}

// pass tries every method once, up to workers at a time, in order except where
// a method has to wait for one it conflicts with. After a cancellation, a
// server that stays away or a tunnel that cannot be removed no method is
// started, but those under way still clean up.
func (r *trialRun) pass(n int, methods []string, workers int) error {
	pending := slices.Clone(methods)
	running := map[int]string{} // slot -> method
	done := make(chan trialOutcome)
	sessions := map[string]*conn{r.plan.iran.id: r.plan.iran.conn, r.plan.kharej.id: r.plan.kharej.conn}
	var stop error
	cut := false
	for {
		for stop == nil && r.ctx.Err() == nil && len(running) < workers {
			i := slices.IndexFunc(pending, func(m string) bool {
				for _, other := range running {
					if conflicts(m, other) {
						return false
					}
				}
				return true
			})
			if i < 0 {
				break
			}
			if stop = r.checkSessions(sessions); stop != nil {
				break
			}
			method, slot := pending[i], 0
			pending = slices.Delete(pending, i, i+1)
			for running[slot] != "" {
				slot++
			}
			running[slot] = method
			go func() {
				w := &trialWorker{trialRun: r, slot: slot, pass: n, method: method}
				done <- w.run()
			}()
		}
		if len(running) == 0 {
			break
		}
		o := <-done
		delete(running, o.slot)
		cut = cut || o.cut
		if stop == nil {
			stop = o.stop
		}
	}
	if stop == nil && (cut || len(pending) > 0) {
		return r.ctx.Err()
	}
	return stop
}

// checkSessions refuses to go on as planned when a server reconnected as an
// older version that cannot do what the plan asks of it.
func (r *trialRun) checkSessions(seen map[string]*conn) error {
	for _, side := range []trialSide{r.plan.iran, r.plan.kharej} {
		c := r.h.liveConn(side.id)
		if !side.trial2 || c == nil || c == seen[side.id] {
			continue
		}
		host, err := r.h.askHost(r.ctx, side.id)
		if err != nil {
			continue // it will fail, or answer, when it is used
		}
		if !slices.Contains(host.Caps, control.CapTrial2) {
			n, _ := r.h.node(side.id)
			return fmt.Errorf("stopped: %s reconnected with an older MeshGate that lacks trial2; run the test again", n.Name)
		}
		seen[side.id] = c
	}
	return nil
}

// trialWorker takes one method through its phases.
type trialWorker struct {
	*trialRun
	slot, pass int
	method     string
	phase      string
	cut        bool
}

// Phases shown to the owner. A worker is waiting whenever it is not doing
// something of its own.
const (
	phaseSetup   = "setup"
	phaseProbe   = "probe"
	phaseWaiting = "waiting"
	phaseSpeed   = "speed"
	phaseCleanup = "cleanup"
)

// enter switches the phase. Work phases are entered and left while the gate is
// held, so the logged times prove what overlapped and what did not.
func (w *trialWorker) enter(phase string) {
	event := func(name string) {
		if w.phase != "" && w.phase != phaseWaiting {
			log.Printf("trial: at=%s slot=%d pass=%d method=%s phase=%s event=%s",
				time.Now().Format("2006-01-02T15:04:05.000Z07:00"), w.slot, w.pass, w.method, w.phase, name)
		}
	}
	event("end")
	w.phase = phase
	w.h.tmu.Lock()
	if phase == "" {
		w.job.active[w.slot] = nil
	} else {
		w.job.active[w.slot] = &TrialActive{Method: w.method, Phase: phase}
	}
	w.h.tmu.Unlock()
	event("start")
}

func (w *trialWorker) run() trialOutcome {
	start := time.Now()
	var res TrialResult
	var stop error
	for try := 0; ; try++ {
		var again bool
		res, stop, again = w.attempt()
		if !again || stop != nil || try == 3 || w.ctx.Err() != nil {
			break
		}
	}
	w.enter("")
	res.Seconds = time.Since(start).Seconds()
	w.report(res)
	return trialOutcome{slot: w.slot, cut: w.cut, stop: stop}
}

// report stores a result: a new row, or the second measurement of one.
func (w *trialWorker) report(res TrialResult) {
	w.emitMu.Lock()
	defer w.emitMu.Unlock()
	w.h.tmu.Lock()
	if w.pass == 1 {
		w.job.results = append(w.job.results, res)
	} else {
		i := slices.IndexFunc(w.job.results, func(r TrialResult) bool { return r.Method == res.Method })
		merged, note := mergeTrial(w.job.results[i], res)
		w.job.results[i] = merged
		if note != "" {
			w.job.notes = append(slices.Clip(w.job.notes), note)
		}
	}
	w.h.tmu.Unlock()
	if w.emit != nil {
		w.emit(res)
	}
}

// attempt deploys, measures and removes the method once. again: a server
// refused the test port, so another one may work.
func (w *trialWorker) attempt() (res TrialResult, stop error, again bool) {
	h, req := w.h, w.plan.req
	res = TrialResult{Method: w.method}
	if why := h.trialBlockedBy(w.method, req.Iran, req.Kharej); why != "" {
		res.Error = why
		return res, nil, false
	}
	ports := req.Ports
	if w.plan.basePort > 0 {
		port, err := w.takePort()
		if err != nil {
			res.Error = err.Error()
			return res, nil, false
		}
		defer func() {
			if !again { // a refused port stays taken for the rest of the run
				w.portMu.Lock()
				delete(w.ports, port)
				w.portMu.Unlock()
			}
		}()
		ports = []string{strconv.Itoa(port)}
	}
	// Engine-carried methods are measured at the HYPER profile: every
	// method gets the same strong engine tuning, so the comparison is
	// fair, and the trial is not cut short by an AUTO boost restarting
	// the engine in the middle of its own speed test. Kernel methods
	// keep AUTO: they have no engine tiers, and HYPER would switch
	// their direct carrier on and measure a different data path.
	profile := ""
	if spec, ok := catalog.LookupMethod(w.method); ok && spec.Userspace {
		profile = catalog.ProfileHyper
	}
	// Each attempt uses a fresh short name, so a delayed removal can never
	// make a following method fail with "tunnel name already exists".
	p, err := h.putTrialPair(PairSpec{Iran: req.Iran, Kharej: req.Kharej, Method: w.method, Ports: ports, Profile: profile})
	if err != nil {
		res.Error = err.Error()
		return res, nil, false
	}
	w.measure(p.ID, &res)
	again = !res.OK && w.plan.basePort > 0 && portRefused.MatchString(res.Error)

	// A server whose hub connection dropped reconnects within seconds; wait
	// for it, so the removal reaches it and later methods are not failed as
	// "offline".
	w.enter(phaseWaiting)
	stop = h.waitTrialNodes(w.ctx, req.Iran, req.Kharej)
	release := h.gate.share()
	w.enter(phaseCleanup)
	rerr := h.removeTrialPair(p.ID)
	w.enter(phaseWaiting)
	release()
	if rerr != nil {
		// Stop: the owner must see what is left, and a tunnel that is still
		// up could disturb the methods after it.
		res.OK, res.Leftover = false, true
		res.Error = strings.TrimPrefix(res.Error+"; could not remove the test tunnel: "+rerr.Error(), "; ")
		stop = fmt.Errorf("stopped: the test tunnel for %s could not be removed (%v); the hub tries again while the server is connected, or remove it on the Tunnels page", w.method, rerr)
	}
	return res, stop, again
}

// portRefused matches how a server says that a forwarded port cannot be used.
var portRefused = regexp.MustCompile(`already forwarded by tunnel|address already in use|is in use by its service|is the tunnel port`)

// measure deploys the pair, waits for it to work and measures its speed.
func (w *trialWorker) measure(id string, res *TrialResult) {
	h, ctx := w.h, w.ctx
	w.enter(phaseWaiting)
	release := h.gate.share()
	unlock := lockFor(&h.pairMu, id)
	var got Pair
	err := ctx.Err()
	if err == nil {
		w.enter(phaseSetup)
		if got, err = h.installPair(ctx, id, trialInstallBudget); err == nil {
			w.enter(phaseProbe)
			got, err = h.probeTrial(ctx, id, w.plan)
		}
		w.enter(phaseWaiting)
	}
	session := [2]*conn{h.liveConn(got.Iran), h.liveConn(got.Kharej)}
	unlock()
	release()
	switch {
	case err != nil:
		res.Error = err.Error()
	case got.State != StateHealthy:
		res.Error = got.State + ": " + got.LastError
	default:
		res.OK = true
	}
	if t := got.IranTest; t != nil {
		res.RTTms, res.Loss, res.JitterMs, res.MTU = t.RTTms, t.Loss, t.JitterMs, t.MTU
		if !t.OK && res.Error == "" {
			res.OK, res.Error = false, "test: "+t.Detail
		}
	}
	if res.OK {
		release := h.gate.own()
		// The tunnel outlives a dropped hub connection, but what answers its
		// speed test ended with the session: another probe starts it again.
		if h.waitTrialNodes(ctx, got.Iran, got.Kharej) == nil && session != [2]*conn{h.liveConn(got.Iran), h.liveConn(got.Kharej)} {
			unlock := lockFor(&h.pairMu, id)
			_, _ = h.probeTrial(ctx, id, w.plan)
			unlock()
		}
		if ctx.Err() == nil {
			w.enter(phaseSpeed)
			res.Speed = h.measureTrialSpeed(ctx, got, w.plan.speedPlan(), w.live)
			w.enter(phaseWaiting)
		}
		release()
	}
	w.cut = ctx.Err() != nil
}

// live shows a running speed test's current rates.
func (w *trialWorker) live(r control.SpeedLiveResult) {
	w.h.tmu.Lock()
	defer w.h.tmu.Unlock()
	w.job.active[w.slot] = &TrialActive{Method: w.method, Phase: phaseSpeed, UpMbps: r.UpMbps, DownMbps: r.DownMbps}
}

// takePort reserves the first port from the requested one up that no other
// worker, tunnel or group uses. It is the listener on Iran and the local
// target on Kharej.
func (r *trialRun) takePort() (int, error) {
	r.portMu.Lock()
	defer r.portMu.Unlock()
	used := r.h.forwardedPorts(r.plan.req.Iran, r.plan.req.Kharej)
	for p := r.plan.basePort; p <= 65535; p++ {
		if !r.ports[p] && !used[p] {
			r.ports[p] = true
			return p, nil
		}
	}
	return 0, fmt.Errorf("no free test port from %d up", r.plan.basePort)
}

// forwardedPorts are the ports the hub knows to be taken on either server.
func (h *Hub) forwardedPorts(nodes ...string) map[int]bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	used := map[int]bool{}
	for _, p := range h.st.Pairs {
		if !slices.Contains(nodes, p.Iran) && !slices.Contains(nodes, p.Kharej) {
			continue
		}
		for _, f := range p.Ports {
			for _, s := range strings.SplitN(f, "=", 2) {
				if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
					used[n] = true
				}
			}
		}
	}
	for _, g := range h.st.Groups {
		if slices.Contains(nodes, g.Iran) {
			used[g.Port] = true
		}
	}
	return used
}

// trialBlockedBy names the owner's tunnel that trying a method would break.
// Only xfrm-ipsec reaches beyond its own tunnel: its policy captures all GRE
// between the two servers, and removing it takes away the policy of another
// xfrm-ipsec tunnel, which would then carry plain GRE.
func (h *Hub) trialBlockedBy(method, iran, kharej string) string {
	if method != "xfrm-ipsec" {
		return ""
	}
	for _, p := range h.Pairs() {
		same := p.Iran == iran && p.Kharej == kharej || p.Iran == kharej && p.Kharej == iran
		if !same || p.Trial || p.IranTunnel == "" && p.KharejTunnel == "" {
			continue
		}
		for _, m := range []string{p.Method, p.BackupMethod} {
			if m != "" && slices.Contains(conflictKeys(m), "gre") {
				return fmt.Sprintf("not tried: xfrm-ipsec takes over all GRE traffic between these two servers and would interrupt your tunnel %q (%s)", p.Name, m)
			}
		}
	}
	return ""
}

// mergeTrial combines two measurements of one method. A second one that
// failed leaves the first as it was, with a note.
func mergeTrial(first, second TrialResult) (TrialResult, string) {
	out := first
	out.Seconds += second.Seconds
	if second.Leftover {
		out.OK, out.Leftover, out.Error = false, true, second.Error
	}
	a, b := first.Speed, second.Speed
	if !second.OK || a == nil || b == nil || !b.Measured {
		why := second.Error
		if why == "" && b != nil {
			why = b.Error
		}
		return out, fmt.Sprintf("%s: the second measurement failed (%s); the first one is kept.", first.Method, why)
	}
	mean := func(x, y float64) float64 { return (x + y) / 2 }
	moved := func(x, y float64) bool { return math.Abs(y-x) > 0.2*x }
	s := *b
	s.UpMbps, s.DownMbps = mean(a.UpMbps, b.UpMbps), mean(a.DownMbps, b.DownMbps)
	s.UpPeakMbps, s.DownPeakMbps = max(a.UpPeakMbps, b.UpPeakMbps), max(a.DownPeakMbps, b.DownPeakMbps)
	s.Complete = a.Complete && b.Complete
	if a.HostLimited {
		s.HostLimited, s.HostLimitReason = true, a.HostLimitReason
	}
	if s.Error == "" {
		s.Error = a.Error
	}
	s.Slow = s.minMbps() < SlowMbps
	out.Speed = &s
	out.Confirmed = s.Complete
	out.Unstable = moved(a.UpMbps, b.UpMbps) || moved(a.DownMbps, b.DownMbps)
	out.RTTms, out.Loss = mean(first.RTTms, second.RTTms), mean(first.Loss, second.Loss)
	switch {
	case first.JitterMs == nil:
		out.JitterMs = second.JitterMs
	case second.JitterMs != nil:
		j := mean(*first.JitterMs, *second.JitterMs)
		out.JitterMs = &j
	}
	if first.MTU == 0 || second.MTU != 0 && second.MTU < first.MTU {
		out.MTU = second.MTU
	}
	return out, ""
}
