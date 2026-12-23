package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestTrialModesAreValidPlans(t *testing.T) {
	for _, mode := range []string{"quick", "deep"} {
		s, err := TrialMode(mode)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateSpeedPlan(s.Plan); err != nil {
			t.Errorf("%s: %v", mode, err)
		}
		// Handshake, ramp and window fit one connection's 27 s life.
		if d := 3000 + s.Plan.RampMS + s.Plan.WindowMS + s.Plan.SettleMS; d > 27000 {
			t.Errorf("%s: final batch lasts %d ms", mode, d)
		}
		s.Plan.Streams[0] = 99 // callers own their copy
		if again, _ := TrialMode(mode); again.Plan.Streams[0] == 99 {
			t.Errorf("%s: settings are shared between callers", mode)
		}
	}
	quick, _ := TrialMode("quick")
	if p := quick.Plan; 2*(p.RampMS+p.WindowMS) > 2500 || p.RampMS+p.WindowMS+p.SettleMS > 4500 || len(p.Streams) != 1 || quick.Confirm != 0 || quick.ProbeCount != 1 {
		t.Errorf("quick settings: %+v", quick)
	}
	deep, _ := TrialMode("deep")
	if deep.Plan.WindowMS < 15000 || deep.Confirm != 3 || deep.ProbeCount != 10 || !reflect.DeepEqual(deep.Plan.Streams, []int{4, 8, 16, 32}) {
		t.Errorf("deep settings: %+v", deep)
	}
	for _, mode := range []string{"", "fast"} {
		if _, err := TrialMode(mode); err == nil {
			t.Errorf("mode %q accepted", mode)
		}
	}
}

func TestPlanBounds(t *testing.T) {
	one := func(ramp, window, stage int, streams ...int) SpeedPlan {
		return SpeedPlan{RampMS: ramp, WindowMS: window, StageMS: stage, Streams: streams}
	}
	for _, p := range []SpeedPlan{one(0, 500, 0, 1), one(3000, 20000, 2000, 4, 8, 16, 32), one(100, 600, 1000, 1, 2)} {
		if err := ValidateSpeedPlan(p); err != nil {
			t.Errorf("%+v refused: %v", p, err)
		}
	}
	settling := func(window, settle int) SpeedPlan {
		p := one(0, window, 0, 8)
		p.SettleMS = settle
		return p
	}
	if err := ValidateSpeedPlan(settling(500, 6000)); err != nil {
		t.Errorf("settling plan refused: %v", err)
	}
	for name, p := range map[string]SpeedPlan{
		"negative settling":    settling(500, -100),
		"long settling":        settling(500, 6100),
		"settling step":        settling(500, 150),
		"over a stream's life": settling(20000, 6000),
		"no streams":           one(500, 1500, 0),
		"too many candidates":  one(500, 1500, 1000, 1, 2, 3, 4, 5),
		"zero streams":         one(500, 1500, 0, 0),
		"over 32 streams":      one(500, 1500, 0, 33),
		"not increasing":       one(500, 1500, 1000, 8, 8),
		"negative ramp":        one(-100, 1500, 0, 8),
		"long ramp":            one(3100, 1500, 0, 8),
		"short window":         one(500, 400, 0, 8),
		"long window":          one(500, 20100, 0, 8),
		"huge window":          one(500, math.MaxInt, 0, 8),
		"not a 100 ms step":    one(550, 1500, 0, 8),
		"window step":          one(500, 1550, 0, 8),
		"stage without need":   one(500, 1500, 1000, 8),
		"missing stage":        one(500, 1500, 0, 4, 8),
		"long stage":           one(500, 1500, 2100, 4, 8),
		"stage step":           one(500, 1500, 1050, 4, 8),
	} {
		if err := ValidateSpeedPlan(p); err == nil {
			t.Errorf("%s accepted: %+v", name, p)
		}
	}
}

// An old Kharej server allows 32 MiB in flight per download stream, and its
// add-on responder takes 16 connections.
func TestPlanLimitsForAnOldResponder(t *testing.T) {
	p := SpeedPlan{RampMS: 3000, WindowMS: 20000, StageMS: 2000, Streams: []int{4, 8, 16, 32}}
	if got := p.For('D', true); !reflect.DeepEqual(got, p) {
		t.Errorf("a new responder needs no limits: %+v", got)
	}
	p.LegacyResponder = true
	for _, c := range []struct {
		dir     byte
		addon   bool
		streams []int
		stage   int
	}{
		{'D', false, []int{2}, 0}, {'D', true, []int{2}, 0},
		{'U', false, []int{4, 8, 16, 32}, 2000}, {'U', true, []int{4, 8, 16}, 2000},
	} {
		got := p.For(c.dir, c.addon)
		if !reflect.DeepEqual(got.Streams, c.streams) || got.StageMS != c.stage || ValidateSpeedPlan(got) != nil {
			t.Errorf("%c addon=%v: %+v", c.dir, c.addon, got)
		}
	}
	if len(p.Streams) != 4 || p.Streams[3] != 32 {
		t.Errorf("the original plan changed: %+v", p)
	}
}

func TestHostLimit(t *testing.T) {
	cpu, core, nic := HostLoad{CPUPct: 90}, HostLoad{CPUPct: 30, CorePct: 95}, HostLoad{NICPct: 90}
	calm := HostLoad{CPUPct: 60, CorePct: 80, NICPct: 70}
	below := HostLoad{CPUPct: 89.9, CorePct: 94.9, NICPct: 89.9}
	bad := HostLoad{CPUPct: math.NaN(), CorePct: math.Inf(1), NICPct: math.NaN()}
	for name, c := range map[string]struct {
		iran, kharej []HostLoad
		want         string
	}{
		"no samples":                      {nil, nil, ""},
		"flat curve on calm hosts":        {[]HostLoad{calm, calm, calm, calm}, []HostLoad{calm, calm, calm}, ""},
		"counters unavailable":            {[]HostLoad{{}, {}, {}}, nil, ""},
		"one busy sample":                 {[]HostLoad{calm, cpu, calm}, nil, ""},
		"gap resets":                      {[]HostLoad{cpu, {}, cpu}, nil, ""},
		"signals do not add up":           {[]HostLoad{cpu, core, nic}, nil, ""},
		"hosts do not add up":             {[]HostLoad{cpu}, []HostLoad{cpu}, ""},
		"just below every limit":          {[]HostLoad{below, below}, nil, ""},
		"not a number":                    {[]HostLoad{bad, bad}, nil, ""},
		"iran cpu":                        {[]HostLoad{calm, cpu, cpu}, nil, "Iran: CPU saturated"},
		"iran core":                       {[]HostLoad{core, core}, nil, "Iran: core pinned"},
		"iran nic":                        {[]HostLoad{nic, nic}, nil, "Iran: NIC near link speed"},
		"kharej cpu":                      {[]HostLoad{calm}, []HostLoad{cpu, cpu}, "Kharej: CPU saturated"},
		"kharej core":                     {nil, []HostLoad{core, core}, "Kharej: core pinned"},
		"kharej nic":                      {nil, []HostLoad{nic, nic}, "Kharej: NIC near link speed"},
		"iran before kharej":              {[]HostLoad{nic, nic}, []HostLoad{cpu, cpu}, "Iran: NIC near link speed"},
		"cpu before core even when later": {[]HostLoad{core, core, cpu, cpu}, nil, "Iran: CPU saturated"},
	} {
		limited, reason := HostLimit(c.iran, c.kharej)
		if reason != c.want || limited != (c.want != "") {
			t.Errorf("%s: %v %q, want %q", name, limited, reason, c.want)
		}
	}
}

// What an old hub sends, and what it reads back, stay the same.
func TestTrialFieldsAreAdditive(t *testing.T) {
	if b := string(MustJSON(SpeedPayload{Name: "a", Bytes: 1, Seconds: 2})); b != `{"name":"a","bytes":1,"seconds":2}` {
		t.Errorf("legacy speed payload: %s", b)
	}
	if b := string(MustJSON(TestResult{Name: "a"})); b != `{"name":"a","ok":false,"rtt_ms":0,"loss_pct":0}` {
		t.Errorf("legacy test result: %s", b)
	}
	if b := string(MustJSON(SpeedResult{})); strings.Contains(b, "peak") || strings.Contains(b, "streams") || strings.Contains(b, "host") {
		t.Errorf("legacy speed result: %s", b)
	}
	var tp TestPayload
	if err := json.Unmarshal(MustJSON(NamePayload{Name: "x"}), &tp); err != nil || tp != (TestPayload{Name: "x"}) {
		t.Errorf("old test payload: %+v %v", tp, err)
	}
	zero := 0.0
	if b := string(MustJSON(TestResult{Name: "a", JitterMs: &zero})); !strings.Contains(b, `"jitter_ms":0`) {
		t.Errorf("a measured zero jitter was dropped: %s", b)
	}
}

func TestSpeedLiveCannotBeReplayed(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	op := Envelope{V: Version, Node: "n", OpID: NewID(), Action: ActSpeedLive,
		Expires: time.Now().Add(time.Minute).UnixMilli(), Payload: MustJSON(NamePayload{Name: "a"})}
	Sign(priv, &op)
	g := NewGuard()
	if err := g.Check(pub, op, "n", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := g.Check(pub, op, "n", time.Now()); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay: %v", err)
	}
}
