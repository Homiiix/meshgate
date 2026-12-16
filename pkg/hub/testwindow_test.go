package hub_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// probeLog records which server was asked to test, in order.
type probeLog struct {
	mu    sync.Mutex
	order []string
}

func (l *probeLog) add(role string) { l.mu.Lock(); l.order = append(l.order, role); l.mu.Unlock() }

// slowFailingProbe answers every test after a delay with a real failure,
// like a node whose `ping -w 1` gets no reply.
type slowFailingProbe struct {
	*fakeExec
	log   *probeLog
	delay time.Duration
}

func (s *slowFailingProbe) Test(ctx context.Context, name string) (control.TestResult, error) {
	s.log.add(s.role)
	time.Sleep(s.delay)
	return control.TestResult{Name: name, Detail: "peer not reachable through the tunnel yet"}, nil
}

// The real trial results showed ipip, xgre and ecmp-lanes as "test on node
// timed out" while both servers had answered "peer not reachable": a retry
// started after the window closed replaced the answers with a timeout. The
// servers' own answer must be reported.
func TestTrialReportsTheServersAnswerNotAWindowTimeout(t *testing.T) {
	r := newRig(t)
	log := &probeLog{}
	r.join("tehran", "10.0.0.1", &slowFailingProbe{fakeExec: newExec("iran"), log: log, delay: 950 * time.Millisecond})
	r.join("frankfurt", "10.0.0.2", &slowFailingProbe{fakeExec: newExec("kharej"), log: log, delay: 950 * time.Millisecond})

	ctx, cancel := context.WithTimeout(r.ctx, 60*time.Second)
	defer cancel()
	var got []hub.TrialResult
	err := r.hub.Trial(ctx, hub.TrialRequest{Iran: "tehran", Kharej: "frankfurt", Methods: []string{"ipip"}, PerTry: 5},
		func(x hub.TrialResult) { got = append(got, x) })
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].OK {
		t.Fatalf("results %+v", got)
	}
	if e := got[0].Error; strings.Contains(e, "timed out") || !strings.Contains(e, "peer not reachable") {
		t.Fatalf("reported %q, want the servers' own answer", e)
	}
	// Kharej is asked first: an add-on's echo responder starts with its test.
	log.mu.Lock()
	defer log.mu.Unlock()
	if len(log.order) < 2 || log.order[0] != "kharej" || log.order[1] != "iran" {
		t.Fatalf("test order %v, want kharej before iran", log.order)
	}
}
