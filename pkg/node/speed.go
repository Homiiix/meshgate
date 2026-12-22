package node

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/speedtest"
	"meshgate/pkg/tunnel"
)

// speedStreams carry the transfer in parallel, like a download manager or
// several users; one stream alone understates what a tunnel can carry.
const speedStreams = 4

// maxSpeedBytes bounds what the hub may ask a node to move per direction.
const maxSpeedBytes = 1 << 30

// speedMeasure is speedtest.MeasureBytes; tests replace it.
var speedMeasure = speedtest.MeasureBytes

// speedWindow is speedtest.MeasureWindow; tests replace it.
var speedWindow = speedtest.MeasureWindow

// speedSlot lets one speed test run at a time on this server: two would
// measure each other.
var speedSlot = make(chan struct{}, 1)

// plannedSpeedLimit bounds a whole planned test inside the hub's 2 minutes.
const plannedSpeedLimit = 115 * time.Second

// Speed measures the tunnel from its Iran end: an upload to the Kharej server
// through the tunnel, then a download. With p.Plan each direction is a time
// window, else a transfer of p.Bytes. A direction that cannot be measured is
// explained in Detail; the error is only for a request this node cannot run
// at all.
func (e *TunnelExecutor) Speed(ctx context.Context, p control.SpeedPayload) (control.SpeedResult, error) {
	if p.Plan != nil {
		if err := control.ValidateSpeedPlan(*p.Plan); err != nil {
			return control.SpeedResult{}, err
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, plannedSpeedLimit)
		defer cancel()
	}
	ctx, end, err := e.track(ctx, p.Name)
	if err != nil {
		return control.SpeedResult{}, err
	}
	defer end()
	_, tc, err := e.find(p.Name)
	if err != nil {
		return control.SpeedResult{}, err
	}
	if tc.Role != "iran" {
		return control.SpeedResult{}, errors.New("the speed test runs from the Iran end of the tunnel")
	}
	if p.Bytes <= 0 || p.Bytes > maxSpeedBytes {
		return control.SpeedResult{}, errors.New("speed test size out of range")
	}
	if p.Plan != nil {
		select {
		case speedSlot <- struct{}{}:
		default:
			return control.SpeedResult{}, errors.New("another speed test is running on this server")
		}
		if m, ok := catalog.LookupMethod(tc.Method); ok && m.UDPOnly {
			<-speedSlot
			return control.SpeedResult{Detail: "this add-on carries only UDP, so its speed cannot be measured over TCP"}, nil
		}
	} else {
		select { // older hubs expect a second test to queue
		case speedSlot <- struct{}{}:
		case <-ctx.Done():
			return control.SpeedResult{}, ctx.Err()
		}
	}
	defer func() { <-speedSlot }()
	limit := min(max(time.Duration(p.Seconds)*time.Second, 5*time.Second), 28*time.Second)
	var dial speedtest.Dial
	if isAddon(tc) {
		dial, err = addonSpeedDial(tc)
	} else {
		dial, err = tunnel.SpeedDial(tc)
	}
	if err != nil {
		return control.SpeedResult{Detail: err.Error()}, nil
	}
	// A tunnel that just came up: the Kharej agent binds its IP within a
	// few seconds, the engine its socket at start.
	if err := waitDialable(ctx, dial, speedReadyWait); err != nil {
		return control.SpeedResult{Detail: "speed test responder not reachable through the tunnel: " + err.Error()}, nil
	}
	if p.Plan != nil {
		return e.plannedSpeed(ctx, tc, dial, *p.Plan), nil
	}
	return measureSpeed(ctx, dial, p.Bytes, limit), nil
}

// plannedSpeed measures upload, then download, by time windows, and tells
// whether this server's own load may have been the limit.
func (e *TunnelExecutor) plannedSpeed(ctx context.Context, tc catalog.TunnelConfig, dial speedtest.Dial, plan control.SpeedPlan) control.SpeedResult {
	live, stop := e.startLive(tc)
	var problems []string
	measured := false
	run := func(dir byte, name string) speedtest.WindowResult {
		w, err := speedWindow(ctx, dial, dir, plan.For(dir, isAddon(tc)), func(mbps float64) { live.set(dir, mbps) })
		if err != nil {
			problems = append(problems, name+": "+speedProblem(err))
		}
		// Open streams that moved nothing measure 0; streams that never
		// opened, or all ended early, measure nothing.
		measured = measured || err == nil || errors.Is(err, speedtest.ErrNoData) || w.Bytes > 0
		return w
	}
	up := run('U', "upload")
	down := run('D', "download")
	res := control.SpeedResult{
		UpMbps: up.Mbps, UpPeakMbps: up.PeakMbps, UpBytes: up.Bytes, UpStreams: up.Streams,
		DownMbps: down.Mbps, DownPeakMbps: down.PeakMbps, DownBytes: down.Bytes, DownStreams: down.Streams,
		Complete: up.Complete && down.Complete, Measured: measured, Detail: strings.Join(problems, "; "),
	}
	res.HostLimited, res.HostLimitReason = control.HostLimit(stop(), nil)
	return res
}

// speedReadyWait covers two of the agent's 5 s listener refreshes.
const speedReadyWait = 12 * time.Second

// waitDialable retries dial until it connects or wait passes.
func waitDialable(ctx context.Context, dial speedtest.Dial, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for {
		c, err := dial(ctx)
		if err == nil {
			_ = c.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(400 * time.Millisecond):
		}
	}
}

func measureSpeed(ctx context.Context, dial speedtest.Dial, bytes int64, limit time.Duration) control.SpeedResult {
	var res control.SpeedResult
	var problems []string
	up, uerr := speedMeasure(ctx, dial, 'U', bytes, speedStreams, limit)
	if uerr != nil {
		problems = append(problems, "upload: "+speedProblem(uerr))
	}
	down, derr := speedMeasure(ctx, dial, 'D', bytes, speedStreams, limit)
	if derr != nil {
		problems = append(problems, "download: "+speedProblem(derr))
	}
	res.UpMbps, res.UpBytes = up.Mbps, up.Bytes
	res.DownMbps, res.DownBytes = down.Mbps, down.Bytes
	res.Complete = uerr == nil && derr == nil && up.Complete && down.Complete
	ran := func(err error) bool { return err == nil || errors.Is(err, speedtest.ErrNoData) }
	res.Measured = ran(uerr) || ran(derr)
	res.Detail = strings.Join(problems, "; ")
	return res
}

func speedProblem(err error) string {
	if strings.Contains(err.Error(), "handshake mismatch") {
		return "the Kharej server's MeshGate does not answer speed tests on this tunnel yet; update it"
	}
	return err.Error()
}

// addonSpeedDial goes through the add-on's first forwarded port; the Kharej
// side's probe responder on the target answers speed tests too.
func addonSpeedDial(tc catalog.TunnelConfig) (speedtest.Dial, error) {
	fs, err := forwardsOf(tc)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fs[0].Listen))
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", addr)
	}, nil
}
