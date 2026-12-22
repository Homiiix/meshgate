package hub

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The gate under load: a speed test is always alone, and a waiting one goes
// before new shared work.
func TestTrialGate(t *testing.T) {
	g := newTrialGate()
	var shared, alone atomic.Int32
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			for range 50 {
				if i%4 == 0 {
					release := g.own()
					if alone.Add(1) != 1 || shared.Load() != 0 {
						t.Error("a speed test was not alone")
					}
					alone.Add(-1)
					release()
				} else {
					release := g.share()
					shared.Add(1)
					if alone.Load() != 0 {
						t.Error("shared work during a speed test")
					}
					shared.Add(-1)
					release()
				}
			}
		})
	}
	wg.Wait()

	first := g.share()
	order := make(chan string, 2)
	go func() { release := g.own(); order <- "speed"; release() }()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		g.mu.Lock()
		n := g.waiting
		g.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the speed test does not wait for shared work")
		}
	}
	go func() { release := g.share(); order <- "setup"; release() }()
	time.Sleep(20 * time.Millisecond)
	first()
	if a, b := <-order, <-order; a != "speed" || b != "setup" {
		t.Fatalf("order: %s, %s", a, b)
	}
}

func TestRankTrialAboveOneGbps(t *testing.T) {
	speed := func(up, down float64) *SpeedCheck {
		return &SpeedCheck{UpMbps: up, DownMbps: down, UpPeakMbps: 99999, Measured: true, Complete: true, Slow: min(up, down) < SlowMbps}
	}
	r := RankTrial([]TrialResult{
		{Method: "tcp", OK: true, Speed: speed(1100, 9000)},
		{Method: "gre", OK: true, Speed: speed(1100.4, 1100.2)},
		{Method: "ipip", OK: true, Speed: speed(12000, 8000)},
		{Method: "udp", OK: true, Speed: speed(250, 9000)},
	})
	var got []string
	for _, x := range r {
		got = append(got, x.Method)
	}
	if strings.Join(got, " ") != "ipip gre tcp udp" {
		t.Fatalf("order %v", got)
	}
}

// A direction that was not measured is missing, not zero: it must not pull
// down the mean.
func TestMergeTrialDoesNotAverageAMissingDirection(t *testing.T) {
	full := TrialResult{Method: "gre", OK: true, RTTms: 10, Speed: &SpeedCheck{UpMbps: 1000, DownMbps: 800, UpStreams: 8, DownStreams: 8, Complete: true, Measured: true}}
	half := TrialResult{Method: "gre", OK: true, RTTms: 20, Speed: &SpeedCheck{UpMbps: 1100, UpStreams: 8, Measured: true, Slow: true, Error: "download: could not open every speed test stream"}}
	out, note := mergeTrial(full, half)
	if s := out.Speed; s.UpMbps != 1000 || s.DownMbps != 800 || s.Slow || !s.Complete || out.Confirmed || out.Unstable {
		t.Errorf("an incomplete repeat changed the first result: %+v %+v", out, out.Speed)
	}
	if !strings.Contains(note, "gre") || !strings.Contains(note, "download: could not open") {
		t.Errorf("note: %q", note)
	}
	out, note = mergeTrial(half, full)
	if s := out.Speed; s.UpMbps != 1000 || s.DownMbps != 800 || s.Slow || out.Confirmed || out.Unstable || note == "" {
		t.Errorf("a complete repeat of an incomplete measurement: %+v %+v %q", out, out.Speed, note)
	}
}

func TestMergeTrialKeepsWorstNews(t *testing.T) {
	s := func(up float64, host bool) *SpeedCheck {
		c := &SpeedCheck{UpMbps: up, DownMbps: 900, Measured: true, Complete: true}
		if host {
			c.HostLimited, c.HostLimitReason = true, "Iran: core pinned"
		}
		return c
	}
	first := TrialResult{Method: "gre", OK: true, RTTms: 10, MTU: 1476, Seconds: 5, Speed: s(400, true)}
	out, note := mergeTrial(first, TrialResult{Method: "gre", OK: true, RTTms: 20, MTU: 1400, Seconds: 6, Speed: s(100, false)})
	if note != "" || !out.Speed.Slow || !out.Speed.HostLimited || out.Speed.HostLimitReason != "Iran: core pinned" || out.MTU != 1400 || out.RTTms != 15 || out.Seconds != 11 || !out.Unstable {
		t.Fatalf("%q %+v %+v", note, out, out.Speed)
	}
	out, _ = mergeTrial(TrialResult{Method: "gre", OK: true, Speed: s(0, false)}, TrialResult{Method: "gre", OK: true, Speed: s(1, false)})
	if !out.Unstable {
		t.Fatal("from nothing to something is not stable")
	}
	out, note = mergeTrial(first, TrialResult{Method: "gre", Error: "boom", Leftover: true})
	if out.OK || !out.Leftover || out.Error != "boom" || !strings.Contains(note, "boom") || out.Speed.UpMbps != 400 {
		t.Fatalf("%q %+v", note, out)
	}
}
