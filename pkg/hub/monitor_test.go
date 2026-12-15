package hub

import (
	"testing"
	"time"
)

func TestSeriesKeepsRecentSamplesAndMinuteAverages(t *testing.T) {
	var s series
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	// 20 minutes at one sample per 30 s: A = minute index, C unknown on odd samples.
	for i := 0; i < 40; i++ {
		at := base.Add(time.Duration(i) * 30 * time.Second)
		c := float32(50)
		if i%2 == 1 {
			c = -1
		}
		s.add(point{T: at.UnixMilli(), A: float32(i / 2), B: 1, C: c, D: float32(i % 2 * 10), Rx: uint64(i * 1000), Tx: uint64(i * 10)})
	}
	now := base.Add(20 * time.Minute)
	if first := s.recent[0].T; first < now.Add(-recentKeep).UnixMilli()-30000 {
		t.Fatalf("recent keeps more than 15 minutes: first sample %v", time.UnixMilli(first).Sub(now))
	}
	if len(s.minutes) != 19 { // minute 19 is still accumulating
		t.Fatalf("minute buckets = %d, want 19", len(s.minutes))
	}
	m := s.minutes[3]
	if m.A != 3 || m.C != 50 || m.D != 5 || m.Rx != 7000 {
		t.Fatalf("minute 3 = %+v (want A 3, C 50 ignoring unknowns, D average 5, last counter 7000)", m)
	}
	w := s.window(time.Hour, now)
	if len(w) != 20 || w[len(w)-1].A != 19 {
		t.Fatalf("1 h window must include the minute in progress: %d points, last %+v", len(w), w[len(w)-1])
	}
	if w := s.window(5*time.Minute, now); len(w) == 0 || w[0].T < now.Add(-5*time.Minute).UnixMilli() {
		t.Fatal("5 minute window from recent samples")
	}
	rx, tx := usage(w)
	if rx != 39000-1000 || tx != 390-10 {
		// minutes hold the last counter of each minute: 1000 (minute 0) .. 39000 (minute 19)
		t.Fatalf("usage over the window rx=%d tx=%d", rx, tx)
	}
}

func TestUsageRestartsWhenACounterGoesBackwards(t *testing.T) {
	ps := []point{{Rx: 100, Tx: 10}, {Rx: 300, Tx: 30}, {Rx: 50, Tx: 5}, {Rx: 80, Tx: 9}}
	rx, tx := usage(ps)
	if rx != 200+30 || tx != 20+4 {
		t.Fatalf("rx=%d tx=%d", rx, tx)
	}
}

func TestSeriesDropsDaysOldMinutes(t *testing.T) {
	var s series
	base := time.Now().Add(-30 * time.Hour)
	for i := 0; i < 30*60; i += 5 { // 30 hours, one sample per 5 minutes
		s.add(point{T: base.Add(time.Duration(i) * time.Minute).UnixMilli(), A: 1, B: 1, C: -1, D: -1})
	}
	if len(s.minutes) == 0 || time.Since(time.UnixMilli(s.minutes[0].T)) > dayKeep+15*time.Minute { // trimmed relative to the last finished minute
		t.Fatalf("minutes older than a day kept: %v", time.Since(time.UnixMilli(s.minutes[0].T)))
	}
}
