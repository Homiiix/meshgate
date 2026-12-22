package control

// Live metrics (ActMetrics).

// MetricsRequest names the tunnels whose latency the node should measure
// (usually the Iran side of each pair). Counters are reported for all tunnels.
type MetricsRequest struct {
	Ping []string `json:"ping,omitempty"`
}

// PingStats is one latency measurement through (or, for port forwards, to
// the far end of) a tunnel.
type PingStats struct {
	OK       bool    `json:"ok"`
	RTTMs    float64 `json:"rtt_ms"`
	JitterMs float64 `json:"jitter_ms"`
	LossPct  float64 `json:"loss_pct"`
	Probe    string  `json:"probe,omitempty"` // icmp, tunnel-echo, l4-stream, l4-tcp
}

// TunnelMetrics is a tunnel's state and traffic counters on one node.
type TunnelMetrics struct {
	TunnelStatus
	TrafficKnown bool       `json:"traffic_known"` // counters are meaningful (add-ons publish none)
	ActiveMethod string     `json:"active_method,omitempty"`
	OnBackup     bool       `json:"on_backup,omitempty"`
	UptimeSec    uint64     `json:"uptime_sec,omitempty"`
	Ping         *PingStats `json:"ping,omitempty"`
}

// HostMetrics is the server's own usage. Network counters are bytes on its
// physical interfaces since boot.
type HostMetrics struct {
	CPUPct    float64 `json:"cpu_pct"`
	Cores     int     `json:"cores"`
	MemUsed   uint64  `json:"mem_used"`
	MemTotal  uint64  `json:"mem_total"`
	DiskUsed  uint64  `json:"disk_used"`
	DiskTotal uint64  `json:"disk_total"`
	Load1     float64 `json:"load1"`
	UptimeSec int64   `json:"uptime_sec"`
	NetRx     uint64  `json:"net_rx"`
	NetTx     uint64  `json:"net_tx"`
	// Caps lists what this node supports (CapTrial2 and so on); older nodes
	// send none.
	Caps         []string `json:"caps,omitempty"`
	MemAvailable uint64   `json:"mem_available,omitempty"` // bytes
}

// CapTrial2: planned speed tests, trial probes, ActSpeedLive, and probes that
// do not queue behind a deploy.
const CapTrial2 = "trial2"

// What a server must promise before a hub makes test tunnels on it.
const (
	CapRemoveTest  = "remove-test"  // ActRemoveTest: removes a test tunnel only if it still is one
	CapFreshImport = "fresh-import" // ImportPayload.Fresh: never replaces a tunnel
)

// NodeMetrics is the answer to ActMetrics.
type NodeMetrics struct {
	Host    HostMetrics     `json:"host"`
	Tunnels []TunnelMetrics `json:"tunnels"`
}
