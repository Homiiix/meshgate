package hub

import (
	"context"
	"math"
	"strings"
	"sync"
	"time"

	"meshgate/pkg/control"
)

// Throughput check: after a tunnel works, its Iran end uploads through it to
// the Kharej server and downloads back. A trial between current servers
// measures time windows (control.SpeedPlan); the Test button and older
// servers move a 100 MiB "file" each way. Below SlowMbps in either direction
// the tunnel is flagged slow (Iranian lines often pass small probes while
// bulk transfer, UDP especially, crawls).
const (
	SlowMbps         = 300
	speedTestBytes   = 100 << 20
	speedTestSeconds = 25 // per direction; the responder ends a stream at 30 s
	speedCallLimit   = 2 * time.Minute
)

// SpeedCheck is a tunnel's last measured throughput.
type SpeedCheck struct {
	UpMbps   float64   `json:"up_mbps"`   // Iran → Kharej; sustained when a time window was measured
	DownMbps float64   `json:"down_mbps"` // Kharej → Iran
	Complete bool      `json:"complete"`  // both directions were measured in full
	Measured bool      `json:"measured"`  // at least one direction has a rate
	Slow     bool      `json:"slow"`      // below SlowMbps in a direction (or one moved nothing)
	Error    string    `json:"error,omitempty"`
	At       time.Time `json:"at"`

	// Time windows only.
	UpPeakMbps   float64 `json:"up_peak_mbps,omitempty"`
	DownPeakMbps float64 `json:"down_peak_mbps,omitempty"`
	UpStreams    int     `json:"up_streams,omitempty"`
	DownStreams  int     `json:"down_streams,omitempty"`
	// HostLimited: a server's own CPU or network card was at its limit, so
	// the tunnel may carry more than was measured.
	HostLimited     bool   `json:"host_limited,omitempty"`
	HostLimitReason string `json:"host_limit_reason,omitempty"`
}

// minMbps is the weaker direction's rate, the one users feel.
func (s *SpeedCheck) minMbps() float64 {
	if s == nil || !s.Measured {
		return 0
	}
	return math.Min(s.UpMbps, s.DownMbps)
}

// measureSpeed runs the fixed-size throughput check on a working pair.
func (h *Hub) measureSpeed(ctx context.Context, p Pair) *SpeedCheck {
	return h.measureTrialSpeed(ctx, p, nil, nil)
}

// speedLiveEvery is how often a running test is polled (a variable for tests).
var speedLiveEvery = time.Second

// measureTrialSpeed runs the throughput check; with a plan it measures time
// windows, passes the Iran server's current rates to live, and watches the
// load of both servers.
func (h *Hub) measureTrialSpeed(ctx context.Context, p Pair, plan *control.SpeedPlan, live func(control.SpeedLiveResult)) *SpeedCheck {
	sc := &SpeedCheck{At: time.Now()}
	ctx, cancel := context.WithTimeout(ctx, speedCallLimit)
	defer cancel()

	var polls sync.WaitGroup
	var iranLoad, kharejLoad []control.HostLoad
	if plan != nil {
		polls.Go(func() {
			h.watchSpeed(ctx, p.Iran, p.ID, p.IranTunnel, func(r control.SpeedLiveResult) {
				iranLoad = append(iranLoad, r.Load)
				if r.Running && live != nil {
					live(r)
				}
			})
		})
		if !plan.LegacyResponder {
			polls.Go(func() {
				h.watchSpeed(ctx, p.Kharej, p.ID, p.KharejTunnel, func(r control.SpeedLiveResult) {
					kharejLoad = append(kharejLoad, r.Load)
				})
			})
		}
	}
	r, err := h.Call(ctx, p.Iran, p.ID, control.ActSpeed, control.SpeedPayload{Name: p.IranTunnel, Bytes: speedTestBytes, Seconds: speedTestSeconds, Plan: plan})
	cancel()
	polls.Wait()

	var res control.SpeedResult
	if err == nil {
		res, err = decodeResult[control.SpeedResult](r)
	}
	if err != nil {
		sc.Error = err.Error()
		if strings.Contains(sc.Error, "unsupported action") {
			sc.Error = "the Iran server's MeshGate cannot measure tunnel speed yet; update it"
		}
		return sc
	}
	sc.UpMbps, sc.DownMbps, sc.Complete, sc.Error = res.UpMbps, res.DownMbps, res.Complete, res.Detail
	sc.UpPeakMbps, sc.DownPeakMbps, sc.UpStreams, sc.DownStreams = res.UpPeakMbps, res.DownPeakMbps, res.UpStreams, res.DownStreams
	// The Iran server judges itself on every sample; only the hub sees Kharej.
	sc.HostLimited, sc.HostLimitReason = res.HostLimited, res.HostLimitReason
	if !sc.HostLimited {
		sc.HostLimited, sc.HostLimitReason = control.HostLimit(iranLoad, kharejLoad)
	}
	// Not measured (responder unreachable, server too old) says nothing about
	// the tunnel; a direction where nothing moved is measured at 0.
	sc.Measured = res.Measured
	sc.Slow = sc.Measured && sc.minMbps() < SlowMbps
	return sc
}

// watchSpeed polls one server's speed-live until ctx ends. A failed poll does
// not affect the measurement, but it is a gap: reported as an empty sample, so
// the load before and after it does not count as consecutive.
func (h *Hub) watchSpeed(ctx context.Context, node, pairID, tunnel string, each func(control.SpeedLiveResult)) {
	tick := time.NewTicker(speedLiveEvery)
	defer tick.Stop()
	for {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		r, err := h.Call(cctx, node, pairID, control.ActSpeedLive, control.NamePayload{Name: tunnel})
		cancel()
		var v control.SpeedLiveResult
		if err == nil {
			if v, err = decodeResult[control.SpeedLiveResult](r); err != nil {
				v = control.SpeedLiveResult{}
			}
		}
		each(v)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
