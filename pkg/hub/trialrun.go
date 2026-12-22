package hub

import (
	"context"
	"errors"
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

	sessMu   sync.Mutex
	sessions map[string]*conn // the connection each server last told its abilities on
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
	notes, err := h.clearOldTrials(ctx, j.plan.req.Iran, j.plan.req.Kharej)
	if len(notes) > 0 {
		h.tmu.Lock()
		j.notes = append(slices.Clip(j.notes), notes...)
		h.tmu.Unlock()
	}
	if err != nil {
		return err
	}
	r := &trialRun{h: h, ctx: ctx, plan: j.plan, job: j, emit: emit, ports: map[int]bool{},
		sessions: map[string]*conn{j.plan.iran.id: j.plan.iran.conn, j.plan.kharej.id: j.plan.kharej.conn}}
	confirm := j.plan.settings.Confirm
	if confirm > 0 {
		r.emit = func(TrialResult) {} // not final before the second pass
	}
	err = r.pass(1, j.plan.req.Methods, j.plan.concurrency)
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
	var stop error
	cut := false
	for {
		for stop == nil && r.ctx.Err() == nil && len(running) < workers {
			i := slices.IndexFunc(pending, func(m string) bool {
				for _, other := range running {
					if r.h.testsConflict(m, other, r.plan.req.Iran, r.plan.req.Kharej) {
						return false
					}
				}
				return true
			})
			if i < 0 {
				break
			}
			if stop = r.checkSessions(); stop != nil {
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
// older version that cannot do what the plan asks of it, or does not say what
// it can do. It waits for a server that is away.
func (r *trialRun) checkSessions() error {
	r.sessMu.Lock()
	defer r.sessMu.Unlock()
	for _, side := range []trialSide{r.plan.iran, r.plan.kharej} {
		for try := 0; side.trial2; try++ {
			if err := r.h.waitTrialNodes(r.ctx, side.id); err != nil {
				return err
			}
			c := r.h.liveConn(side.id)
			if c == nil {
				continue
			}
			if c == r.sessions[side.id] {
				break
			}
			host, err := r.h.askHost(r.ctx, side.id)
			switch {
			case r.ctx.Err() != nil:
				return r.ctx.Err()
			case err == nil && !slices.Contains(host.Caps, control.CapTrial2):
				return fmt.Errorf("stopped: %s reconnected with an older MeshGate that lacks trial2; run the test again", r.h.nodeName(side.id))
			case err == nil && r.h.liveConn(side.id) == c:
				r.sessions[side.id] = c
			case try >= 2:
				return fmt.Errorf("stopped: %s reconnected and does not tell what it supports (%v); run the test again", r.h.nodeName(side.id), err)
			}
		}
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
	unfit := w.measure(p.ID, &res)
	again = !res.OK && w.plan.basePort > 0 && portRefused.MatchString(res.Error)

	// A server whose hub connection dropped reconnects within seconds; wait
	// for it, so the removal reaches it and later methods are not failed as
	// "offline".
	w.enter(phaseWaiting)
	if stop = h.waitTrialNodes(w.ctx, req.Iran, req.Kharej); stop == nil {
		stop = unfit
	}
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

// measure deploys the pair, waits for it to work and measures its speed. stop:
// the servers no longer fit the plan, so nothing else may be tried.
func (w *trialWorker) measure(id string, res *TrialResult) (stop error) {
	h, ctx := w.h, w.ctx
	w.enter(phaseWaiting)
	release := h.gate.share()
	unlock := lockFor(&h.pairMu, id)
	var got Pair
	err := ctx.Err()
	if err == nil {
		stop = w.checkSessions()
		err = stop
	}
	if err == nil {
		if why := h.serverRefuses(ctx, w.method, w.plan.req.Iran, w.plan.req.Kharej); why != "" {
			err = errors.New(why)
		}
	}
	if err == nil && !w.plan.kharej.trial2 {
		err = h.nameFree(ctx, id)
	}
	if err == nil {
		w.enter(phaseSetup)
		if got, err = h.installPair(ctx, id, trialInstallBudget); err == nil {
			w.enter(phaseProbe)
			got, err = h.probeTrial(ctx, id, w.plan)
		}
		w.enter(phaseWaiting)
	}
	session := w.connections()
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
		stop = w.speed(id, got, session, res)
		release()
	}
	if w.cut = ctx.Err() != nil; w.cut {
		return nil // stopped by the owner, not by the servers
	}
	return stop
}

func (w *trialWorker) connections() [2]*conn {
	return [2]*conn{w.h.liveConn(w.plan.req.Iran), w.h.liveConn(w.plan.req.Kharej)}
}

// speed measures a tunnel that worked on the given connections. The caller
// owns the gate. While the tunnel waited for its turn a server may have
// reconnected, even as an older version: the plan must still fit both. The
// tunnel outlives a dropped hub connection, but what answers its speed test
// ended with it: another probe starts that again.
func (w *trialWorker) speed(id string, p Pair, session [2]*conn, res *TrialResult) (stop error) {
	h, ctx := w.h, w.ctx
	for try := 0; ; try++ {
		if ctx.Err() != nil {
			return nil
		}
		stop = h.waitTrialNodes(ctx, p.Iran, p.Kharej)
		if stop == nil {
			stop = w.checkSessions()
		}
		if stop != nil {
			if ctx.Err() == nil {
				res.Speed = &SpeedCheck{At: time.Now(), Error: "not measured: " + stop.Error()}
			}
			return stop
		}
		now := w.connections()
		if now == session {
			break
		}
		if try == 3 {
			res.OK, res.Error = false, "a server kept reconnecting to the hub, so the tunnel could not be measured"
			return nil
		}
		unlock := lockFor(&h.pairMu, id)
		_, err := h.probeTrial(ctx, id, w.plan)
		unlock()
		// A probe cut off by another drop says nothing about the tunnel.
		if session = now; err != nil && ctx.Err() == nil && w.connections() == now {
			res.OK, res.Error = false, "the tunnel did not answer anymore after a server reconnected to the hub: "+err.Error()
			return nil
		}
	}
	w.enter(phaseSpeed)
	res.Speed = h.measureTrialSpeed(ctx, p, w.plan.speedPlan(), w.live)
	w.enter(phaseWaiting)
	return nil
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

// mergeTrial combines two measurements of one method. Only two complete ones
// have a mean: a direction that was not measured in full is missing, not 0.
// Otherwise the complete one counts, or the first, with a note.
func mergeTrial(first, second TrialResult) (TrialResult, string) {
	out := first
	out.Seconds += second.Seconds
	if second.Leftover {
		out.OK, out.Leftover, out.Error = false, true, second.Error
	}
	a, b := first.Speed, second.Speed
	if !second.OK || a == nil || b == nil || !b.Complete {
		why := second.Error
		if why == "" && b != nil {
			why = b.Error
		}
		return out, fmt.Sprintf("%s: the second measurement was not complete (%s); the first one is kept.", first.Method, why)
	}
	if !a.Complete {
		out.Speed = b
		return out, fmt.Sprintf("%s: the first measurement was not complete (%s); the second one is used.", first.Method, a.Error)
	}
	mean := func(x, y float64) float64 { return (x + y) / 2 }
	moved := func(x, y float64) bool { return math.Abs(y-x) > 0.2*x }
	s := *b
	s.UpMbps, s.DownMbps = mean(a.UpMbps, b.UpMbps), mean(a.DownMbps, b.DownMbps)
	s.UpPeakMbps, s.DownPeakMbps = max(a.UpPeakMbps, b.UpPeakMbps), max(a.DownPeakMbps, b.DownPeakMbps)
	if a.HostLimited {
		s.HostLimited, s.HostLimitReason = true, a.HostLimitReason
	}
	if s.Error == "" {
		s.Error = a.Error
	}
	s.Slow = s.minMbps() < SlowMbps
	out.Speed = &s
	out.Confirmed = true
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
