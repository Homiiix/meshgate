package control

import (
	"errors"
	"fmt"
	"math"
)

// Every number of the two trial modes is in this file; the hub's estimate and
// the node's measurement both read it from here.

// TrialSettings is what one mode measures.
type TrialSettings struct {
	Plan       SpeedPlan // per direction
	ProbeCount int       // latency probes per end
	Confirm    int       // best methods measured a second time
}

// TrialMode returns the settings of "quick" or "deep".
func TrialMode(mode string) (TrialSettings, error) {
	switch mode {
	case "quick":
		// Tuned against docs/qa/baseline-v2.10.0.md, where a method costs
		// about 6.5 s and Quick may take half. Most methods are steady within
		// a second and end there. Slow start over a long path and the udp
		// transport take longer; the settling time is as much as one method
		// can use without taking Quick past half. 16 streams ramp faster but
		// made WireGuard's rate unstable.
		return TrialSettings{ProbeCount: 1,
			Plan: SpeedPlan{RampMS: 200, WindowMS: 500, SettleMS: 3800, Streams: []int{8}}}, nil
	case "deep":
		return TrialSettings{ProbeCount: 10, Confirm: 3,
			Plan: SpeedPlan{RampMS: 3000, WindowMS: 20000, StageMS: 2000, Streams: []int{4, 8, 16, 32}}}, nil
	}
	return TrialSettings{}, fmt.Errorf("unknown mode %q; valid modes: quick, deep", mode)
}

// SpeedPlan is a time-window measurement of one direction: the best stream
// count is searched for StageMS per candidate, then RampMS is discarded and
// WindowMS measured. The connections of one batch live under 28 s, because an
// older responder ends a stream at 30 s.
type SpeedPlan struct {
	RampMS   int   `json:"ramp_ms"`
	WindowMS int   `json:"window_ms"`
	StageMS  int   `json:"stage_ms"`
	Streams  []int `json:"streams"`
	// SettleMS, if set, is how much longer a direction may take until the rate
	// held steady for one window.
	SettleMS int `json:"settle_ms,omitempty"`
	// LegacyResponder: the Kharej server predates trial2 (see For).
	LegacyResponder bool `json:"legacy_responder,omitempty"`
}

// ValidateSpeedPlan bounds what a node accepts from the hub.
func ValidateSpeedPlan(p SpeedPlan) error {
	step := func(ms, lo, hi int) bool { return ms >= lo && ms <= hi && ms%100 == 0 }
	if !step(p.RampMS, 0, 3000) || !step(p.WindowMS, 500, 20000) {
		return errors.New("speed plan: ramp or window out of range")
	}
	if !step(p.SettleMS, 0, 6000) || p.RampMS+p.WindowMS+p.SettleMS > 23000 {
		return errors.New("speed plan: settling time out of range")
	}
	if len(p.Streams) < 1 || len(p.Streams) > 4 {
		return errors.New("speed plan: 1 to 4 stream counts are allowed")
	}
	prev := 0
	for _, n := range p.Streams {
		if n <= prev || n > 32 {
			return errors.New("speed plan: stream counts must increase and stay within 1 to 32")
		}
		prev = n
	}
	if len(p.Streams) == 1 && p.StageMS != 0 || len(p.Streams) > 1 && !step(p.StageMS, 1000, 2000) {
		return errors.New("speed plan: stage out of range")
	}
	return nil
}

// For is the plan for one direction ('U' or 'D') after the limits of an old
// Kharej responder: it lets 32 MiB per download stream be in flight, so two
// streams reach the 64 MiB total, and its add-on responder accepts 16
// connections.
func (p SpeedPlan) For(dir byte, addon bool) SpeedPlan {
	limit := 32
	switch {
	case !p.LegacyResponder:
		return p
	case dir == 'D':
		limit = 2
	case addon:
		limit = 16
	}
	var streams []int
	for _, n := range p.Streams {
		if n = min(n, limit); len(streams) == 0 || n != streams[len(streams)-1] {
			streams = append(streams, n)
		}
	}
	p.Streams = streams
	if len(streams) == 1 {
		p.StageMS = 0
	}
	return p
}

// HostLoad is a server's own load over about one second; 0 = unavailable.
type HostLoad struct {
	CPUPct  float64 `json:"cpu_pct"`  // all cores together
	CorePct float64 `json:"core_pct"` // the busiest core
	NICPct  float64 `json:"nic_pct"`  // of the underlay interface's link speed
}

// HostLimit reports whether a server itself, not the path, may have limited a
// speed test. It needs evidence: the same signal at its limit in two
// consecutive samples of the same server. Speeds that stop rising with more
// streams are not evidence.
func HostLimit(iran, kharej []HostLoad) (bool, string) {
	signals := []struct {
		reason string
		limit  float64
		value  func(HostLoad) float64
	}{
		{"CPU saturated", 90, func(l HostLoad) float64 { return l.CPUPct }},
		{"core pinned", 95, func(l HostLoad) float64 { return l.CorePct }},
		{"NIC near link speed", 90, func(l HostLoad) float64 { return l.NICPct }},
	}
	for _, host := range []struct {
		name  string
		loads []HostLoad
	}{{"Iran", iran}, {"Kharej", kharej}} {
		for _, s := range signals {
			run := 0
			for _, l := range host.loads {
				if v := s.value(l); v < s.limit || math.IsNaN(v) || math.IsInf(v, 0) {
					run = 0
				} else if run++; run == 2 {
					return true, host.name + ": " + s.reason
				}
			}
		}
	}
	return false, ""
}
