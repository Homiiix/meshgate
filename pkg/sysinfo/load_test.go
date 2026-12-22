package sysinfo

import (
	"math"
	"testing"
	"time"
)

const statBefore = `cpu  1000 0 500 8000 500 0 0 0 0 0
cpu0 500 0 250 4000 250 0 0 0 0 0
cpu1 500 0 250 4000 250 0 0 0 0 0
intr 12345
ctxt 1
`

// +200 ticks: cpu0 fully busy, cpu1 half idle, half waiting for the disk.
const statAfter = `cpu  1040 0 540 8050 550 0 20 0 0 0
cpu0 540 0 290 4000 250 0 20 0 0 0
cpu1 500 0 250 4050 300 0 0 0 0 0
intr 12999
`

func TestLoadBetweenCounters(t *testing.T) {
	now := time.Now()
	a := LoadCounters{at: now, cpu: parseStat(statBefore), nic: nicCounters{rx: 1000, tx: 5000, mbps: 1000}}
	b := LoadCounters{at: now.Add(time.Second), cpu: parseStat(statAfter), nic: nicCounters{rx: 1000 + 118_750_000, tx: 5000 + 1000, mbps: 1000}}
	l := a.Until(b)
	if l.CPUPct != 50 || l.CorePct != 100 || math.Abs(l.NICPct-95) > 0.01 {
		t.Fatalf("load: %+v, want cpu 50, core 100, nic 95", l)
	}
	for name, c := range map[string][2]LoadCounters{
		"first sample":       {{}, b},
		"no time passed":     {a, a},
		"counters went back": {LoadCounters{at: now, cpu: b.cpu, nic: b.nic}, LoadCounters{at: now.Add(time.Second), cpu: a.cpu, nic: a.nic}},
		"unreadable":         {a, {at: now.Add(time.Second)}},
	} {
		if l := c[0].Until(c[1]); l != (Load{}) {
			t.Errorf("%s: %+v, want unavailable", name, l)
		}
	}
	// Unknown link speed (virtual NICs say -1) is not evidence.
	a.nic.mbps, b.nic.mbps = 0, 0
	if l := a.Until(b); l.NICPct != 0 || l.CPUPct != 50 {
		t.Errorf("unknown link speed: %+v", l)
	}
}

func TestReadLoadOnThisHost(t *testing.T) {
	a := ReadLoad("127.0.0.1")
	time.Sleep(150 * time.Millisecond)
	l := a.Until(ReadLoad("127.0.0.1"))
	if l.CPUPct < 0 || l.CPUPct > 100 || l.CorePct < l.CPUPct || l.CorePct > 100 || l.NICPct != 0 {
		t.Errorf("%+v (loopback is not a physical link)", l)
	}
	if snap := new(Sampler).Sample(); snap.MemAvailable == 0 || snap.MemAvailable > snap.MemTotal {
		t.Errorf("available memory %d of %d", snap.MemAvailable, snap.MemTotal)
	}
}
