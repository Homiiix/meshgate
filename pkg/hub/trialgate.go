package hub

import "sync"

// trialGate keeps speed tests undisturbed: setups, probes and removals of
// test tunnels share it, a speed test holds it alone. A waiting speed test
// goes before new shared work, so the tests of several ready tunnels run back
// to back and the setups and removals between them overlap.
type trialGate struct {
	mu      sync.Mutex
	change  *sync.Cond
	shared  int  // holders
	alone   bool // held by a speed test
	waiting int  // speed tests waiting
}

func newTrialGate() *trialGate {
	g := &trialGate{}
	g.change = sync.NewCond(&g.mu)
	return g
}

func (g *trialGate) share() (release func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for g.alone || g.waiting > 0 {
		g.change.Wait()
	}
	g.shared++
	return func() {
		g.mu.Lock()
		g.shared--
		g.mu.Unlock()
		g.change.Broadcast()
	}
}

func (g *trialGate) own() (release func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.waiting++
	for g.alone || g.shared > 0 {
		g.change.Wait()
	}
	g.waiting--
	g.alone = true
	return func() {
		g.mu.Lock()
		g.alone = false
		g.mu.Unlock()
		g.change.Broadcast()
	}
}
