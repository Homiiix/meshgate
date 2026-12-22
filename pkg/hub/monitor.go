package hub

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"meshgate/pkg/control"
)

// Live view: the hub polls every online server for host usage and tunnel
// counters (and latency on each pair's Iran side), and keeps two histories in
// memory: every sample for the last 15 minutes and per-minute averages for 24
// hours. It polls every 5 s while a dashboard shows the Live page and every
// 30 s otherwise, so a quiet hub stays cheap. History is not saved to disk.

const (
	liveFast    = 5 * time.Second
	liveSlow    = 30 * time.Second
	liveWatched = 45 * time.Second // a Live page view keeps fast polling this long
	recentKeep  = 15 * time.Minute
	dayKeep     = 24 * time.Hour
)

// point is one sample. Pairs: A,B = Mbit/s in/out on the Iran side, C = RTT
// ms, D = loss %, Rx/Tx = byte counters. Servers: A = CPU %, B = memory %,
// C,D = NIC Mbit/s in/out. Unknown values are -1.
type point struct {
	T          int64 // unix ms
	A, B, C, D float32
	Rx, Tx     uint64
}

type minuteAcc struct {
	min            int64 // minute start, unix ms
	n, nc, nd      int
	c, d           float64
	dmax           float32
	rx, tx         uint64
	haveA, haveB   int
	sumAOK, sumBOK float64
}

// series keeps both resolutions of one metric stream.
type series struct {
	recent  []point
	minutes []point
	acc     minuteAcc
}

func (s *series) add(p point) {
	s.recent = append(s.recent, p)
	cut := p.T - recentKeep.Milliseconds()
	i := 0
	for i < len(s.recent) && s.recent[i].T < cut {
		i++
	}
	if i > 0 {
		s.recent = append(s.recent[:0], s.recent[i:]...)
	}
	m := p.T - p.T%60000
	if s.acc.n > 0 && s.acc.min != m {
		s.flush()
	}
	a := &s.acc
	a.min = m
	a.n++
	if p.A >= 0 {
		a.haveA++
		a.sumAOK += float64(p.A)
	}
	if p.B >= 0 {
		a.haveB++
		a.sumBOK += float64(p.B)
	}
	if p.C >= 0 {
		a.nc++
		a.c += float64(p.C)
	}
	if p.D >= 0 {
		a.nd++
		a.d += float64(p.D)
		a.dmax = max(a.dmax, p.D)
	}
	a.rx, a.tx = p.Rx, p.Tx
}

func avg(sum float64, n int) float32 {
	if n == 0 {
		return -1
	}
	return float32(sum / float64(n))
}

func (s *series) flush() {
	a := s.acc
	s.minutes = append(s.minutes, point{T: a.min, A: avg(a.sumAOK, a.haveA), B: avg(a.sumBOK, a.haveB), C: avg(a.c, a.nc), D: avg(a.d, a.nd), Rx: a.rx, Tx: a.tx})
	cut := a.min - dayKeep.Milliseconds()
	i := 0
	for i < len(s.minutes) && s.minutes[i].T < cut {
		i++
	}
	if i > 0 {
		s.minutes = append(s.minutes[:0], s.minutes[i:]...)
	}
	s.acc = minuteAcc{}
}

// window returns the points to draw for a range; long ranges use minutes plus
// the minute in progress.
func (s *series) window(r time.Duration, now time.Time) []point {
	cut := now.Add(-r).UnixMilli()
	src := s.recent
	if r > recentKeep {
		src = s.minutes
		if s.acc.n > 0 {
			a := s.acc
			src = append(append([]point(nil), src...), point{T: a.min, A: avg(a.sumAOK, a.haveA), B: avg(a.sumBOK, a.haveB), C: avg(a.c, a.nc), D: avg(a.d, a.nd), Rx: a.rx, Tx: a.tx})
		}
	}
	out := make([]point, 0, len(src))
	for _, p := range src {
		if p.T >= cut {
			out = append(out, p)
		}
	}
	return out
}

// pairLive is the latest state of one pair.
type pairLive struct {
	at                time.Time
	service           string
	up, linkUp, onBkp bool
	active            string
	trafficKnown      bool
	rxMbps, txMbps    float32 // -1 unknown
	rxTotal, txTotal  uint64
	ping              *control.PingStats
	uptime            uint64
	prevRx, prevTx    uint64
	prevAt            time.Time
	prevTunnel        string
	hist              series
	missing           bool // the Iran server no longer reports this tunnel
}

type nodeLive struct {
	at             time.Time
	host           control.HostMetrics
	hasHost        bool
	rxMbps, txMbps float32
	prevRx, prevTx uint64
	prevAt         time.Time
	err            string
	hist           series
}

type monitor struct {
	mu       sync.Mutex
	pairs    map[string]*pairLive
	nodes    map[string]*nodeLive
	total    series
	seen     atomic.Int64 // unix ms of the last Live page request
	wake     chan struct{}
	stop     chan struct{}
	done     chan struct{}
	started  sync.Once
	stopOnce sync.Once
}

func newMonitor() *monitor {
	return &monitor{pairs: map[string]*pairLive{}, nodes: map[string]*nodeLive{}, wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{})}
}

// StartMonitor runs the live-metrics poll loop until Close. The Live page
// also starts it on first use.
func (h *Hub) StartMonitor() {
	h.mon.started.Do(func() {
		go func() {
			defer close(h.mon.done)
			t := time.NewTimer(2 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-h.mon.stop:
					return
				case <-t.C:
				case <-h.mon.wake:
				}
				h.sampleOnce(context.Background())
				next := liveSlow
				if time.Since(time.UnixMilli(h.mon.seen.Load())) < liveWatched {
					next = liveFast
				}
				if !t.Stop() {
					select {
					case <-t.C:
					default:
					}
				}
				t.Reset(next)
			}
		}()
	})
}

func (h *Hub) stopMonitor() {
	if h.mon == nil {
		return
	}
	h.mon.stopOnce.Do(func() { close(h.mon.stop) }) // Close may run twice
	h.mon.started.Do(func() { close(h.mon.done) })  // never started
	<-h.mon.done
}

// watchLive marks the Live page as open; the first view after a quiet period
// samples at once.
func (h *Hub) watchLive() {
	h.StartMonitor()
	prev := h.mon.seen.Swap(time.Now().UnixMilli())
	if time.Since(time.UnixMilli(prev)) > liveWatched {
		select {
		case h.mon.wake <- struct{}{}:
		default:
		}
	}
}

func mbps(cur, prev uint64, dt time.Duration) float32 {
	if cur < prev || dt <= 0 {
		return -1
	}
	return float32(float64(cur-prev) * 8 / dt.Seconds() / 1e6)
}

// sampleOnce polls every online server once (in parallel) and records.
func (h *Hub) sampleOnce(ctx context.Context) {
	nodes := h.Nodes()
	pairs := h.Pairs()
	pingOn := map[string][]string{} // node -> Iran tunnel names
	for _, p := range pairs {
		if p.IranTunnel != "" && !isTrialPairName(p.Name) { // extra probes would disturb a trial
			pingOn[p.Iran] = append(pingOn[p.Iran], p.IranTunnel)
		}
	}
	type answer struct {
		id  string
		m   control.NodeMetrics
		err error
		old bool // node predates ActMetrics: counters only
	}
	answers := make(chan answer, len(nodes))
	var wg sync.WaitGroup
	for _, n := range nodes {
		if !n.Online {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			r, err := h.Call(cctx, id, "", control.ActMetrics, control.MetricsRequest{Ping: pingOn[id]})
			if err != nil && strings.Contains(err.Error(), "unsupported action") {
				r, err = h.Call(cctx, id, "", control.ActStatus, control.NamePayload{})
				if err == nil {
					st, derr := decodeResult[[]control.TunnelStatus](r)
					var m control.NodeMetrics
					for _, s := range st {
						m.Tunnels = append(m.Tunnels, control.TunnelMetrics{TunnelStatus: s, TrafficKnown: true})
					}
					answers <- answer{id: id, m: m, err: derr, old: true}
					return
				}
			}
			if err != nil {
				answers <- answer{id: id, err: err}
				return
			}
			m, err := decodeResult[control.NodeMetrics](r)
			answers <- answer{id: id, m: m, err: err}
		}(n.ID)
	}
	wg.Wait()
	close(answers)
	byNode := map[string]answer{}
	for a := range answers {
		byNode[a.id] = a
	}
	now := time.Now()
	ms := now.UnixMilli()

	h.mon.mu.Lock()
	defer h.mon.mu.Unlock()
	alive := map[string]bool{}
	for _, n := range nodes {
		alive[n.ID] = true
		nl := h.mon.nodes[n.ID]
		if nl == nil {
			nl = &nodeLive{}
			h.mon.nodes[n.ID] = nl
		}
		a, ok := byNode[n.ID]
		switch {
		case !ok:
			nl.err = "offline"
			nl.rxMbps, nl.txMbps = -1, -1
			nl.hist.add(point{T: ms, A: -1, B: -1, C: -1, D: -1})
			continue
		case a.err != nil:
			nl.err = a.err.Error()
			nl.hist.add(point{T: ms, A: -1, B: -1, C: -1, D: -1})
			continue
		}
		nl.err = ""
		nl.at = now
		p := point{T: ms, A: -1, B: -1, C: -1, D: -1}
		if !a.old {
			nl.host, nl.hasHost = a.m.Host, true
			p.A = float32(a.m.Host.CPUPct)
			if a.m.Host.MemTotal > 0 {
				p.B = float32(float64(a.m.Host.MemUsed) * 100 / float64(a.m.Host.MemTotal))
			}
			nl.rxMbps, nl.txMbps = -1, -1
			if !nl.prevAt.IsZero() {
				nl.rxMbps = mbps(a.m.Host.NetRx, nl.prevRx, now.Sub(nl.prevAt))
				nl.txMbps = mbps(a.m.Host.NetTx, nl.prevTx, now.Sub(nl.prevAt))
			}
			nl.prevRx, nl.prevTx, nl.prevAt = a.m.Host.NetRx, a.m.Host.NetTx, now
			p.C, p.D = nl.rxMbps, nl.txMbps
		}
		nl.hist.add(p)
	}
	for id := range h.mon.nodes {
		if !alive[id] {
			delete(h.mon.nodes, id)
		}
	}

	var totRx, totTx float32
	totKnown := false
	seen := map[string]bool{}
	for _, p := range pairs {
		seen[p.ID] = true
		pl := h.mon.pairs[p.ID]
		if pl == nil {
			pl = &pairLive{rxMbps: -1, txMbps: -1}
			h.mon.pairs[p.ID] = pl
		}
		a, ok := byNode[p.Iran]
		var tm *control.TunnelMetrics
		if ok && a.err == nil && p.IranTunnel != "" {
			for i := range a.m.Tunnels {
				if a.m.Tunnels[i].Name == p.IranTunnel {
					tm = &a.m.Tunnels[i]
					break
				}
			}
		}
		pt := point{T: ms, A: -1, B: -1, C: -1, D: -1}
		if tm == nil {
			pl.missing = ok && a.err == nil && p.IranTunnel != ""
			pl.up, pl.linkUp, pl.ping = false, false, nil
			pl.rxMbps, pl.txMbps = -1, -1
			pl.service = ""
			pl.hist.add(pt)
			continue
		}
		pl.missing = false
		pl.at = now
		pl.service, pl.up, pl.linkUp = tm.Service, tm.Up, tm.LinkUp
		pl.active, pl.onBkp, pl.uptime, pl.trafficKnown = tm.ActiveMethod, tm.OnBackup, tm.UptimeSec, tm.TrafficKnown
		pl.rxMbps, pl.txMbps = -1, -1
		if tm.TrafficKnown && pl.prevTunnel == p.IranTunnel && !pl.prevAt.IsZero() {
			pl.rxMbps = mbps(tm.RxBytes, pl.prevRx, now.Sub(pl.prevAt))
			pl.txMbps = mbps(tm.TxBytes, pl.prevTx, now.Sub(pl.prevAt))
		}
		pl.prevRx, pl.prevTx, pl.prevAt, pl.prevTunnel = tm.RxBytes, tm.TxBytes, now, p.IranTunnel
		pl.rxTotal, pl.txTotal = tm.RxBytes, tm.TxBytes
		pl.ping = tm.Ping
		pt.A, pt.B = pl.rxMbps, pl.txMbps
		if tm.TrafficKnown {
			pt.Rx, pt.Tx = tm.RxBytes, tm.TxBytes
		}
		if tm.Ping != nil {
			if tm.Ping.OK {
				pt.C, pt.D = float32(tm.Ping.RTTMs), float32(tm.Ping.LossPct)
			} else {
				pt.D = 100
			}
		}
		pl.hist.add(pt)
		if pl.rxMbps >= 0 {
			totRx += pl.rxMbps
			totTx += pl.txMbps
			totKnown = true
		}
	}
	for id := range h.mon.pairs {
		if !seen[id] {
			delete(h.mon.pairs, id)
		}
	}
	tp := point{T: ms, A: -1, B: -1, C: -1, D: -1}
	if totKnown {
		tp.A, tp.B = totRx, totTx
	}
	h.mon.total.add(tp)
}
