package hub

import (
	"math"
	"net/http"
	"time"
)

// GET /api/live?range=15m|1h|6h|24h: the Live page's data, columnar so a
// 24-hour view of many tunnels stays small.

type liveSeries struct {
	T []int64   `json:"t"` // unix ms
	A []float32 `json:"a"`
	B []float32 `json:"b"`
	C []float32 `json:"c,omitempty"`
	D []float32 `json:"d,omitempty"`
}

func r2(v float32) float32 {
	if v < 0 {
		return -1
	}
	return float32(math.Round(float64(v)*100) / 100)
}

func toSeries(ps []point, withCD bool) liveSeries {
	s := liveSeries{T: make([]int64, len(ps)), A: make([]float32, len(ps)), B: make([]float32, len(ps))}
	if withCD {
		s.C, s.D = make([]float32, len(ps)), make([]float32, len(ps))
	}
	for i, p := range ps {
		s.T[i], s.A[i], s.B[i] = p.T, r2(p.A), r2(p.B)
		if withCD {
			s.C[i], s.D[i] = r2(p.C), r2(p.D)
		}
	}
	return s
}

// usage is the traffic counted between the first and last known counters of
// a window; a counter that went backwards (tunnel recreated) restarts the sum.
func usage(ps []point) (rx, tx uint64) {
	var prev *point
	for i := range ps {
		p := &ps[i]
		if p.Rx == 0 && p.Tx == 0 {
			continue
		}
		if prev != nil {
			if p.Rx >= prev.Rx {
				rx += p.Rx - prev.Rx
			}
			if p.Tx >= prev.Tx {
				tx += p.Tx - prev.Tx
			}
		}
		prev = p
	}
	return rx, tx
}

type livePair struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Method       string     `json:"method"`
	Active       string     `json:"active_method,omitempty"`
	OnBackup     bool       `json:"on_backup,omitempty"`
	Iran         string     `json:"iran"`
	Kharej       string     `json:"kharej"`
	State        string     `json:"state"`
	Service      string     `json:"service,omitempty"`
	Up           bool       `json:"up"`
	LinkUp       bool       `json:"link_up"`
	Missing      bool       `json:"missing,omitempty"`
	TrafficKnown bool       `json:"traffic_known"`
	RxMbps       float32    `json:"rx_mbps"`
	TxMbps       float32    `json:"tx_mbps"`
	RxTotal      uint64     `json:"rx_total"`
	TxTotal      uint64     `json:"tx_total"`
	UsedRx       uint64     `json:"used_rx"`
	UsedTx       uint64     `json:"used_tx"`
	RTT          float32    `json:"rtt"` // -1 unknown
	Jitter       float32    `json:"jitter"`
	Loss         float32    `json:"loss"`
	Probe        string     `json:"probe,omitempty"`
	UptimeSec    uint64     `json:"uptime_sec,omitempty"`
	Hist         liveSeries `json:"hist"`
}

type liveNode struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Online    bool       `json:"online"`
	Error     string     `json:"error,omitempty"`
	HasHost   bool       `json:"has_host"`
	CPU       float32    `json:"cpu"`
	Cores     int        `json:"cores"`
	MemUsed   uint64     `json:"mem_used"`
	MemTotal  uint64     `json:"mem_total"`
	DiskUsed  uint64     `json:"disk_used"`
	DiskTotal uint64     `json:"disk_total"`
	Load1     float32    `json:"load1"`
	UptimeSec int64      `json:"uptime_sec"`
	RxMbps    float32    `json:"rx_mbps"`
	TxMbps    float32    `json:"tx_mbps"`
	Hist      liveSeries `json:"hist"`
}

var liveRanges = map[string]time.Duration{"15m": 15 * time.Minute, "1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour}

func (s *web) live(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	d, ok := liveRanges[rng]
	if !ok {
		rng, d = "15m", 15*time.Minute
	}
	s.h.watchLive()
	now := time.Now()
	nodes := s.h.Nodes()
	pairs := s.h.Pairs()
	m := s.h.mon
	m.mu.Lock()
	defer m.mu.Unlock()
	out := struct {
		Range    string     `json:"range"`
		Interval int        `json:"interval"`
		Now      int64      `json:"now"`
		Total    liveSeries `json:"total"`
		Pairs    []livePair `json:"pairs"`
		Nodes    []liveNode `json:"nodes"`
	}{Range: rng, Interval: int(liveFast.Seconds()), Now: now.UnixMilli(), Total: toSeries(m.total.window(d, now), false)}
	for _, p := range pairs {
		lp := livePair{ID: p.ID, Name: p.Name, Method: p.Method, Iran: p.Iran, Kharej: p.Kharej, State: p.State, RxMbps: -1, TxMbps: -1, RTT: -1, Jitter: -1, Loss: -1}
		if pl := m.pairs[p.ID]; pl != nil {
			win := pl.hist.window(d, now)
			lp.Service, lp.Up, lp.LinkUp, lp.Missing = pl.service, pl.up, pl.linkUp, pl.missing
			lp.Active, lp.OnBackup, lp.UptimeSec, lp.TrafficKnown = pl.active, pl.onBkp, pl.uptime, pl.trafficKnown
			lp.RxMbps, lp.TxMbps = r2(pl.rxMbps), r2(pl.txMbps)
			lp.RxTotal, lp.TxTotal = pl.rxTotal, pl.txTotal
			lp.UsedRx, lp.UsedTx = usage(win)
			if pl.ping != nil {
				lp.Probe = pl.ping.Probe
				if pl.ping.OK {
					lp.RTT, lp.Jitter, lp.Loss = r2(float32(pl.ping.RTTMs)), r2(float32(pl.ping.JitterMs)), r2(float32(pl.ping.LossPct))
				} else {
					lp.Loss = 100
				}
			}
			lp.Hist = toSeries(win, true)
		}
		out.Pairs = append(out.Pairs, lp)
	}
	for _, n := range nodes {
		ln := liveNode{ID: n.ID, Name: n.Name, Online: n.Online, RxMbps: -1, TxMbps: -1}
		if nl := m.nodes[n.ID]; nl != nil {
			ln.Error, ln.HasHost = nl.err, nl.hasHost
			if nl.hasHost {
				hh := nl.host
				ln.CPU, ln.Cores, ln.MemUsed, ln.MemTotal = r2(float32(hh.CPUPct)), hh.Cores, hh.MemUsed, hh.MemTotal
				ln.DiskUsed, ln.DiskTotal, ln.Load1, ln.UptimeSec = hh.DiskUsed, hh.DiskTotal, r2(float32(hh.Load1)), hh.UptimeSec
			}
			ln.RxMbps, ln.TxMbps = r2(nl.rxMbps), r2(nl.txMbps)
			ln.Hist = toSeries(nl.hist.window(d, now), true)
		}
		out.Nodes = append(out.Nodes, ln)
	}
	writeJSON(w, http.StatusOK, out)
}
