package hub_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// metricsExec is a node that reports live metrics with counters that grow.
type metricsExec struct {
	*fakeExec
	mu      sync.Mutex
	rx, tx  uint64
	pinged  []string
	block   chan struct{} // Create waits on it (a slow deploy)
	entered chan struct{}
}

func (m *metricsExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	if m.block != nil {
		close(m.entered)
		<-m.block
	}
	return m.fakeExec.Create(tc)
}

func (m *metricsExec) Metrics(ctx context.Context, req control.MetricsRequest) (control.NodeMetrics, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rx += 12_500_000 // 100 Mbit per sample
	m.tx += 1_250_000
	m.pinged = append(m.pinged, req.Ping...)
	out := control.NodeMetrics{Host: control.HostMetrics{CPUPct: 12.5, Cores: 2, MemUsed: 512 << 20, MemTotal: 1 << 30, NetRx: m.rx * 2, NetTx: m.tx * 2}}
	st, _ := m.fakeExec.Status("")
	for _, s := range st {
		tm := control.TunnelMetrics{TunnelStatus: s, TrafficKnown: true}
		tm.RxBytes, tm.TxBytes = m.rx, m.tx
		for _, n := range req.Ping {
			if n == s.Name {
				tm.Ping = &control.PingStats{OK: true, RTTMs: 70.4, JitterMs: 1.2, Probe: "icmp"}
			}
		}
		out.Tunnels = append(out.Tunnels, tm)
	}
	return out, nil
}

func TestLiveMetricsRatesLatencyAndServerUsage(t *testing.T) {
	r := newRig(t)
	iranEx := &metricsExec{fakeExec: newExec("iran")}
	iran := r.join("tehran", "10.0.0.1", iranEx)
	kh := r.join("frankfurt", "10.0.0.2", newExec("kharej")) // an older node: no metrics action
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kh, Method: "tcp", Ports: []string{"443"}})
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	p, err := r.hub.Deploy(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	r.hub.SampleOnce(ctx)
	time.Sleep(1100 * time.Millisecond)
	r.hub.SampleOnce(ctx)

	var live struct {
		Pairs []struct {
			Name   string
			RxMbps float32 `json:"rx_mbps"`
			TxMbps float32 `json:"tx_mbps"`
			RTT    float32 `json:"rtt"`
			Up     bool    `json:"up"`
			Probe  string  `json:"probe"`
			UsedRx uint64  `json:"used_rx"`
			Hist   struct {
				T    []int64
				A, C []float32
			}
		}
		Nodes []struct {
			Name    string
			HasHost bool    `json:"has_host"`
			CPU     float32 `json:"cpu"`
			RxMbps  float32 `json:"rx_mbps"`
			Error   string
		}
	}
	body := r.get(t, "/api/live?range=15m")
	if err := json.Unmarshal(body, &live); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	if len(live.Pairs) != 1 {
		t.Fatalf("pairs: %s", body)
	}
	lp := live.Pairs[0]
	// 100 Mbit per ~1.1 s sample interval: between 70 and 100 Mbit/s.
	if lp.RxMbps < 70 || lp.RxMbps > 101 || lp.TxMbps < 7 || lp.TxMbps > 10.1 || lp.RTT != 70.4 || lp.Probe != "icmp" || !lp.Up {
		t.Fatalf("pair live: %+v", lp)
	}
	if lp.UsedRx != 12_500_000 || len(lp.Hist.T) != 2 || lp.Hist.A[0] != -1 {
		t.Fatalf("usage %d, history %+v", lp.UsedRx, lp.Hist)
	}
	iranEx.mu.Lock()
	pinged := append([]string(nil), iranEx.pinged...)
	iranEx.mu.Unlock()
	// At least the two polls the test made; the monitor may add one more.
	if len(pinged) < 2 {
		t.Fatalf("latency asked for %v, want the Iran tunnel %q", pinged, p.IranTunnel)
	}
	for _, name := range pinged {
		if name != p.IranTunnel {
			t.Fatalf("latency asked for %v, want the Iran tunnel %q", pinged, p.IranTunnel)
		}
	}
	for _, n := range live.Nodes {
		switch n.Name {
		case "tehran":
			if !n.HasHost || n.CPU != 12.5 || n.RxMbps < 140 {
				t.Fatalf("iran server: %+v", n)
			}
		case "frankfurt":
			if n.HasHost || n.Error != "" {
				t.Fatalf("an older node gives counters only, without an error: %+v", n)
			}
		}
	}
}

// Metrics must not wait for a deploy running on the same node.
func TestLiveMetricsAnswerDuringADeploy(t *testing.T) {
	r := newRig(t)
	iranEx := &metricsExec{fakeExec: newExec("iran"), block: make(chan struct{}), entered: make(chan struct{})}
	iran := r.join("tehran", "10.0.0.1", iranEx)
	kh := r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kh, Method: "tcp", Ports: []string{"443"}})
	deployed := make(chan struct{})
	go func() { _, _ = r.hub.Deploy(r.ctx, p.ID); close(deployed) }()
	<-iranEx.entered
	// Let the deploy finish before the test's temp dirs are removed.
	defer func() { close(iranEx.block); <-deployed }()
	ctx, cancel := context.WithTimeout(r.ctx, 3*time.Second)
	defer cancel()
	if _, err := r.hub.Call(ctx, iran, "", control.ActMetrics, control.MetricsRequest{}); err != nil {
		t.Fatalf("metrics waited behind the deploy: %v", err)
	}
}

func (r *rig) get(t *testing.T, path string) []byte {
	t.Helper()
	_ = r.hub.SetPassword("correct horse battery")
	c := r.client()
	if code := c.login("correct horse battery"); code != 200 {
		t.Fatalf("login: %d", code)
	}
	req, _ := http.NewRequest("GET", r.srv.URL+path, nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s: %d %s", path, resp.StatusCode, b)
	}
	return b
}
