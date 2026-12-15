package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/speedtest"
	"meshgate/pkg/tcpmss"
)

// speedPort is the agent's speed responder (agent.BenchPort): on the tunnel
// IPs for L3/L2 tunnels and always on 127.0.0.1.
var speedPort = agentBenchPort

// SpeedDial returns how the Iran end of a built-in tunnel reaches the speed
// responder on the Kharej server through the tunnel itself:
//   - L3/L2: TCP to the peer's tunnel IP;
//   - L4 (no interface): the Iran engine's local socket, which opens a tunnel
//     stream to 127.0.0.1 on the Kharej server.
func SpeedDial(tc catalog.TunnelConfig) (speedtest.Dial, error) {
	eff := Effective(tc)
	if eff.InterfaceLess() {
		if tc.Role != "iran" {
			return nil, errors.New("the speed test runs from the Iran end of a layer-4 tunnel")
		}
		sock := filepath.Join(L4Dir, Dev(tc.Name), "tg.sock")
		return func(ctx context.Context) (net.Conn, error) {
			c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", sock)
			if err != nil {
				return nil, err
			}
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(speedPort))
			if _, err := c.Write(hdr[:]); err != nil {
				_ = c.Close()
				return nil, err
			}
			return c, nil
		}, nil
	}
	if eff.TunRemote4 == "" {
		return nil, errors.New("this tunnel has no IPv4 tunnel address to test through")
	}
	addr := net.JoinHostPort(eff.TunRemote4, strconv.Itoa(speedPort))
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second, Control: tcpmss.ControlBBR}).DialContext(ctx, "tcp", addr)
	}, nil
}
