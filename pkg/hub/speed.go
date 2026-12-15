package hub

import (
	"context"
	"math"
	"strings"
	"time"

	"meshgate/pkg/control"
)

// Throughput check: after a tunnel works, its Iran end uploads a 100 MiB
// "file" to the Kharej server through the tunnel and downloads as much back.
// Below SlowMbps in either direction the tunnel is flagged slow (Iranian
// lines often pass small probes while bulk transfer, UDP especially, crawls).
const (
	SlowMbps         = 300
	speedTestBytes   = 100 << 20
	speedTestSeconds = 25 // per direction; the responder ends a stream at 30 s
	speedCallLimit   = 2 * time.Minute
)

// SpeedCheck is a tunnel's last measured throughput.
type SpeedCheck struct {
	UpMbps   float64   `json:"up_mbps"`   // Iran → Kharej
	DownMbps float64   `json:"down_mbps"` // Kharej → Iran
	Complete bool      `json:"complete"`  // 100 MiB moved each way within the time limit
	Measured bool      `json:"measured"`  // at least one direction has a rate
	Slow     bool      `json:"slow"`      // below SlowMbps in a direction (or one moved nothing)
	Error    string    `json:"error,omitempty"`
	At       time.Time `json:"at"`
}

// minMbps is the weaker direction's rate, the one users feel.
func (s *SpeedCheck) minMbps() float64 {
	if s == nil || !s.Measured {
		return 0
	}
	return math.Min(s.UpMbps, s.DownMbps)
}

// measureSpeed runs the throughput check on a working pair.
func (h *Hub) measureSpeed(ctx context.Context, p Pair) *SpeedCheck {
	sc := &SpeedCheck{At: time.Now()}
	ctx, cancel := context.WithTimeout(ctx, speedCallLimit)
	defer cancel()
	r, err := h.Call(ctx, p.Iran, p.ID, control.ActSpeed, control.SpeedPayload{Name: p.IranTunnel, Bytes: speedTestBytes, Seconds: speedTestSeconds})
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
	// Not measured (responder unreachable, server too old) says nothing about
	// the tunnel; a direction where nothing moved is measured at 0.
	sc.Measured = res.Measured
	sc.Slow = sc.Measured && sc.minMbps() < SlowMbps
	return sc
}
