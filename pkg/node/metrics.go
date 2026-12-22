package node

import (
	"context"
	"sync"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/sysinfo"
	"meshgate/pkg/tunnel"
)

// MetricsExecutor is the optional live-metrics half of an Executor.
type MetricsExecutor interface {
	Metrics(ctx context.Context, req control.MetricsRequest) (control.NodeMetrics, error)
}

var hostSampler sysinfo.Sampler

// measurePing is a variable so tests can stub the network.
var measurePing = func(tc catalog.TunnelConfig) control.PingStats {
	p := tunnel.MeasurePing(tc)
	return control.PingStats{OK: p.OK, RTTMs: p.RTTMs, JitterMs: p.JitterMs, LossPct: p.LossPct, Probe: p.Probe}
}

// pingBudget bounds the latency probes of one metrics call; a probe that runs
// longer is reported as unknown (its ping process ends on its own timeout).
const pingBudget = 6 * time.Second

func (e *TunnelExecutor) Metrics(ctx context.Context, req control.MetricsRequest) (control.NodeMetrics, error) {
	var out control.NodeMetrics
	snap := hostSampler.Sample()
	out.Host = control.HostMetrics{CPUPct: snap.CPUPct, Cores: snap.Cores, MemUsed: snap.MemUsed, MemTotal: snap.MemTotal,
		DiskUsed: snap.DiskUsed, DiskTotal: snap.DiskTotal, Load1: snap.Load[0], UptimeSec: snap.UptimeSec,
		NetRx: snap.RxTotal, NetTx: snap.TxTotal, MemAvailable: snap.MemAvailable,
		Caps: []string{control.CapTrial2, control.CapRemoveTest, control.CapFreshImport}}

	st, err := e.store()
	if err != nil {
		return out, err
	}
	tcs := append([]catalog.TunnelConfig(nil), st.Tunnels...)
	states := tunnel.GetStatuses(tcs)
	want := map[string]bool{}
	for _, n := range req.Ping {
		want[n] = true
	}
	out.Tunnels = make([]control.TunnelMetrics, len(tcs))
	type res struct {
		i int
		p control.PingStats
	}
	results := make(chan res, len(tcs))
	sem := make(chan struct{}, 6)
	pending := 0
	for i, tc := range tcs {
		s := states[i]
		m := control.TunnelMetrics{
			TunnelStatus: control.TunnelStatus{Name: tc.Name, Method: tc.Method, Role: tc.Role, Service: s.Service,
				LinkUp: s.LinkUp, Up: s.Up(), RxBytes: s.RxBytes, TxBytes: s.TxBytes},
			TrafficKnown: s.TrafficKnown, ActiveMethod: s.Method, OnBackup: s.OnBackup,
		}
		if s.UptimeSec != nil {
			m.UptimeSec = *s.UptimeSec
		}
		out.Tunnels[i] = m
		if want[tc.Name] && s.Up() {
			pending++
			go func(i int, tc catalog.TunnelConfig) {
				sem <- struct{}{}
				defer func() { <-sem }()
				results <- res{i, measurePing(tc)}
			}(i, tc)
		}
	}
	deadline := time.NewTimer(pingBudget)
	defer deadline.Stop()
	for ; pending > 0; pending-- {
		select {
		case r := <-results:
			p := r.p
			out.Tunnels[r.i].Ping = &p
		case <-deadline.C:
			return out, nil
		case <-ctx.Done():
			return out, nil
		}
	}
	return out, nil
}

// metricsMu keeps one metrics call at a time; metrics never wait for a deploy.
var metricsMu sync.Mutex
