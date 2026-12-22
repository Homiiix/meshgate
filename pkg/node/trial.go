package node

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"

	"meshgate/pkg/agent"
	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/speedtest"
	"meshgate/pkg/sysinfo"
	"meshgate/pkg/tunlisten"
	"meshgate/pkg/tunnel"
)

// Trials probe and measure tunnels while the node deploys others, so probes
// and speed tests do not take the change lane. Each one is tracked by tunnel
// name instead: removing a tunnel first ends the work that uses it.

// work is one running probe or speed test.
type work struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// track registers work on a tunnel; call end when it is over. It fails while
// the tunnel is being removed.
func (e *TunnelExecutor) track(ctx context.Context, name string) (_ context.Context, end func(), err error) {
	e.workMu.Lock()
	defer e.workMu.Unlock()
	if e.removing[name] {
		return nil, nil, fmt.Errorf("tunnel %q is being removed", name)
	}
	ctx, cancel := context.WithCancel(ctx)
	w := &work{cancel: cancel, done: make(chan struct{})}
	if e.works == nil {
		e.works = map[string]map[*work]bool{}
	}
	if e.works[name] == nil {
		e.works[name] = map[*work]bool{}
	}
	e.works[name][w] = true
	return ctx, func() {
		cancel()
		e.workMu.Lock()
		delete(e.works[name], w)
		if len(e.works[name]) == 0 {
			delete(e.works, name)
		}
		e.workMu.Unlock()
		close(w.done)
	}, nil
}

// fence ends the tunnel's running work, waits for it and refuses new work
// until release. Its caller holds e.mu, so a name is fenced once at a time.
func (e *TunnelExecutor) fence(name string) (release func()) {
	e.workMu.Lock()
	if e.removing == nil {
		e.removing = map[string]bool{}
	}
	e.removing[name] = true
	var running []*work
	for w := range e.works[name] {
		running = append(running, w)
	}
	e.workMu.Unlock()
	for _, w := range running {
		w.cancel()
	}
	for _, w := range running {
		<-w.done
	}
	return func() {
		e.workMu.Lock()
		delete(e.removing, name)
		e.workMu.Unlock()
	}
}

// TrialTest probes the tunnel for a trial: it retries until the verified peer
// answers or ctx ends, then measures as much as the mode asks for.
func (e *TunnelExecutor) TrialTest(ctx context.Context, p control.TestPayload) (control.TestResult, error) {
	s, err := control.TrialMode(p.Mode)
	if err != nil {
		return control.TestResult{}, err
	}
	ctx, end, err := e.track(ctx, p.Name)
	if err != nil {
		return control.TestResult{}, err
	}
	defer end()
	_, tc, err := e.find(p.Name)
	if err != nil {
		return control.TestResult{}, err
	}
	if tc.Role == "kharej" && !isAddon(tc) {
		startSpeedResponder(ctx, tc)
	}
	for try := 0; ; try++ {
		res := trialProbe(ctx, tc, s.ProbeCount, p.Mode == "deep", try)
		if res.OK {
			return res, nil
		}
		select {
		case <-ctx.Done():
			return res, nil
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func trialProbe(ctx context.Context, tc catalog.TunnelConfig, count int, deep bool, try int) control.TestResult {
	st := tunnel.GetStatus(tc)
	if isAddon(tc) {
		return trialAddon(ctx, tc, st.Service, count, try)
	}
	res := control.TestResult{Name: tc.Name}
	// A layer-4 engine writes its link count only every 2 s; TrialPing asks it
	// for the peer directly.
	l4 := tunnel.Effective(tc).InterfaceLess()
	if st.Service != "active" || !l4 && !st.LinkUp {
		res.Detail = fmt.Sprintf("service %s, link up %v", st.Service, st.LinkUp)
		return res
	}
	if l4 && tc.Role == "kharej" {
		// Asked on this end, the engine dials and drops an extra carrier
		// connection. Over KCP the Iran end keeps that dead one in use for a
		// while, and streams of the speed test get stuck on it. The Iran
		// end's probe is an authenticated echo from here, so it proves both.
		res.OK, res.Detail = true, "engine running; the Iran end verifies the peer"
		return res
	}
	// The first answer may include neighbour discovery or a dial, so it only
	// proves the peer; the measured probes follow.
	if !tunnel.TrialPing(ctx, tc, 1).OK {
		res.Detail = "peer not reachable through the tunnel yet"
		return res
	}
	ping := tunnel.TrialPing(ctx, tc, count)
	if ping.Samples >= 2 {
		res.JitterMs = &ping.JitterMs
	}
	if ping.Samples == 0 && ctx.Err() == nil {
		// A passive layer-4 end has no round trip of its own.
		if p := tunnel.MeasurePing(tc); p.OK {
			ping = p
		}
	}
	res.OK, res.RTTms, res.Loss = true, ping.RTTMs, ping.LossPct
	if eff := tunnel.Effective(tc); deep && tc.Role == "iran" && !eff.InterfaceLess() {
		if mtu, source := tunnel.ProbePathMTU(ctx, eff.TunLocal4, eff.TunRemote4); source == "path" {
			res.MTU = mtu
		}
	}
	return res
}

func trialAddon(ctx context.Context, tc catalog.TunnelConfig, service string, count, try int) control.TestResult {
	res := control.TestResult{Name: tc.Name}
	if service != "active" {
		res.Detail = "add-on service " + service
		return res
	}
	if tc.Role == "kharej" {
		var err error
		if res.Detail, res.OK, err = startKharejEcho(ctx, tc, trialEchoLifetime); err != nil {
			res.Detail = err.Error()
		}
		return res
	}
	// A tool can accept before its transport is up and then never answer on
	// that connection: give up early at first, and later wait longer.
	rtts, loss, detail := iranRounds(ctx, tc, count, []time.Duration{time.Second << min(try, 3)})
	res.OK, res.Loss, res.Detail = len(rtts) > 0, loss, detail
	if res.OK {
		res.RTTms = median(rtts)
	}
	if len(rtts) >= 2 {
		steps := 0.0
		for i := 1; i < len(rtts); i++ {
			steps += math.Abs(rtts[i] - rtts[i-1])
		}
		jitter := steps / float64(len(rtts)-1)
		res.JitterMs = &jitter
	}
	return res
}

// startSpeedResponder answers speed tests on this tunnel's own address right
// away. The agent does the same, but notices a new tunnel only at its next
// refresh, up to 5 s later, while the trial would be waiting.
func startSpeedResponder(ctx context.Context, tc catalog.TunnelConfig) {
	eff := tunnel.Effective(tc)
	if eff.InterfaceLess() || !tunnel.IsConcreteIP(eff.TunLocal4) {
		return
	}
	addr := net.JoinHostPort(eff.TunLocal4, strconv.Itoa(agent.BenchPort))
	id, key := "speed "+addr, probeKey(tc)
	echoMu.Lock()
	defer echoMu.Unlock()
	if ctx.Err() != nil || claim(id, key, true) { // canceled: nobody would stop it
		return
	}
	ln, err := tunlisten.Listen(context.Background(), addr)
	if err != nil {
		if !errors.Is(err, syscall.EADDRINUSE) { // in use: the agent was first
			log.Printf("speed responder on %s: %v", addr, err)
		}
		return
	}
	_, stop := speedtest.ServeListener(ln)
	me := &responder{key: key, trial: true}
	timer := time.AfterFunc(trialEchoLifetime, func() { stop(); echoes.CompareAndDelete(id, me) })
	me.stop = func() { timer.Stop(); stop() }
	echoes.Store(id, me)
}

// EndSession stops the responders started for trials: the hub that asked for
// them is gone.
func (e *TunnelExecutor) EndSession() {
	stopResponders(func(r *responder) bool { return r.trial })
}

// newLoadMeter returns a function that reports this server's load since its
// previous call (a variable for tests).
var newLoadMeter = func(localIP string) func() control.HostLoad {
	prev := sysinfo.ReadLoad(localIP)
	return func() control.HostLoad {
		now := sysinfo.ReadLoad(localIP)
		l := prev.Until(now)
		prev = now
		return control.HostLoad(l)
	}
}

// loadEvery is how often a speed test samples the load (a variable for tests).
var loadEvery = time.Second

// liveSpeed is what speed-live reports for one tunnel.
type liveSpeed struct {
	mu       sync.Mutex
	running  bool
	up, down float64
	load     control.HostLoad // newest interval not reported yet
	// Without a running test each poll is a sample of its own.
	meter  func() control.HostLoad
	polled time.Time
}

func (e *TunnelExecutor) liveOf(name string) *liveSpeed {
	e.liveMu.Lock()
	defer e.liveMu.Unlock()
	if e.live == nil {
		e.live = map[string]*liveSpeed{}
	}
	if e.live[name] == nil {
		e.live[name] = &liveSpeed{}
	}
	return e.live[name]
}

func (e *TunnelExecutor) dropLive(name string) {
	e.liveMu.Lock()
	delete(e.live, name)
	e.liveMu.Unlock()
}

// startLive samples this server's load during a speed test. stop ends that,
// clears the live values and returns the samples.
func (e *TunnelExecutor) startLive(tc catalog.TunnelConfig) (l *liveSpeed, stop func() []control.HostLoad) {
	l = e.liveOf(tc.Name)
	l.mu.Lock()
	l.running = true
	l.mu.Unlock()
	meter := newLoadMeter(tunnel.Effective(tc).LocalIP)
	quit, done := make(chan struct{}), make(chan struct{})
	var loads []control.HostLoad
	go func() {
		defer close(done)
		tick := time.NewTicker(loadEvery)
		defer tick.Stop()
		for {
			select {
			case <-quit:
				return
			case <-tick.C:
			}
			load := meter()
			loads = append(loads, load)
			l.mu.Lock()
			l.load = load
			l.mu.Unlock()
		}
	}()
	return l, func() []control.HostLoad {
		close(quit)
		<-done
		e.dropLive(tc.Name)
		return loads
	}
}

func (l *liveSpeed) set(dir byte, mbps float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if dir == 'U' {
		l.up = mbps
	} else {
		l.down = mbps
	}
}

// SpeedLive reports the running speed test's latest rates (Iran end) and this
// server's load. Each load interval is reported once, so a fast poller cannot
// mistake one busy second for two.
func (e *TunnelExecutor) SpeedLive(ctx context.Context, p control.NamePayload) (control.SpeedLiveResult, error) {
	_, end, err := e.track(ctx, p.Name)
	if err != nil {
		return control.SpeedLiveResult{}, err
	}
	defer end()
	_, tc, err := e.find(p.Name)
	if err != nil {
		return control.SpeedLiveResult{}, err
	}
	l := e.liveOf(p.Name)
	l.mu.Lock()
	defer l.mu.Unlock()
	res := control.SpeedLiveResult{Running: l.running, UpMbps: l.up, DownMbps: l.down}
	if l.running {
		res.Load, l.load = l.load, control.HostLoad{}
		return res, nil
	}
	gap := time.Since(l.polled)
	l.polled = time.Now()
	if l.meter == nil {
		l.meter = newLoadMeter(tunnel.Effective(tc).LocalIP)
		return res, nil
	}
	// Too short an interval is noise, a long one is not about this test.
	if load := l.meter(); gap >= 200*time.Millisecond && gap <= 5*time.Second {
		res.Load = load
	}
	return res, nil
}
