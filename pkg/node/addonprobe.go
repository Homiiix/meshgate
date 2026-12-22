package node

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"

	"meshgate/pkg/addon"
	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/speedtest"
)

// Add-on tunnels are port forwards with no interface to ping, so they are
// tested end to end: the Kharej side briefly runs a responder on the
// forwarded target (only on a loopback target, only if the port is free), and
// the Iran side sends challenges through the forwarded port and times the
// answers. The responder answers with an HMAC keyed by the tunnel secret, so
// only this tunnel's own far end can pass: an unrelated echo service, or a
// tool that accepts locally while its transport is down, fails. TCP first;
// UDP for UDP-only tools.

const (
	// The hub runs a speed test right after the test, through the same
	// responder: it lives long enough for both directions.
	echoLifetime = 3 * time.Minute
	// A trial's speed test can wait behind those of other tunnels. Removing
	// the tunnel ends its responder; this only bounds a lost removal.
	trialEchoLifetime = 10 * time.Minute
	echoMaxConns      = 64 // concurrent TCP probe connections per responder
	probeMsgLen       = 32
	probeCount        = 5
)

// Warm-up rounds before the counted ones, for a plain test.
var (
	tcpWarmup = []time.Duration{5 * time.Second}
	udpWarmup = []time.Duration{5 * time.Second, 3 * time.Second, 3 * time.Second, 3 * time.Second}
)

// prefixedConn replays bytes already read from Conn before the rest.
type prefixedConn struct {
	net.Conn
	r io.Reader
}

func (c prefixedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// echoes holds the running responders: "tcp|udp|speed host:port" ->
// *responder. echoMu makes checking for one and starting it a single step.
var (
	echoes sync.Map
	echoMu sync.Mutex
)

type responder struct {
	key   []byte
	trial bool // long-lived, ends with the hub session
	stop  func()
}

// claim reports whether a responder for this key already runs on id and lives
// long enough. One started for another tunnel (another key) is stopped so this
// tunnel's responder can take the port; its probe would fail against our key
// anyway. The caller holds echoMu.
func claim(id string, key []byte, trial bool) (running bool) {
	v, ok := echoes.Load(id)
	if !ok {
		return false
	}
	r := v.(*responder)
	if hmac.Equal(r.key, key) && (r.trial || !trial) {
		return true
	}
	r.stop()
	echoes.CompareAndDelete(id, v)
	return false
}

// stopResponders ends every responder that match accepts, with its accepted
// connections.
func stopResponders(match func(*responder) bool) {
	echoMu.Lock()
	defer echoMu.Unlock()
	echoes.Range(func(id, v any) bool {
		if r := v.(*responder); match(r) {
			r.stop()
			echoes.CompareAndDelete(id, v)
		}
		return true
	})
}

func isAddon(tc catalog.TunnelConfig) bool {
	m, ok := catalog.LookupMethod(tc.Method)
	return ok && m.Family == catalog.FamilyAddon
}

func forwardsOf(tc catalog.TunnelConfig) ([]addon.Forward, error) {
	var all []addon.Forward
	for _, p := range tc.Ports {
		fs, err := addon.ParseForwards(p)
		if err != nil {
			return nil, err
		}
		all = append(all, fs...)
	}
	if len(all) == 0 {
		return nil, errors.New("no forwarded port to test through")
	}
	return all, nil
}

func targetHost(tc catalog.TunnelConfig) string {
	if tc.ForwardHost == "" {
		return "127.0.0.1"
	}
	return tc.ForwardHost
}

// probeKey binds probe answers to this tunnel's secret.
func probeKey(tc catalog.TunnelConfig) []byte {
	k := sha256.Sum256([]byte("meshgate/addon-probe|" + tc.Token))
	return k[:]
}

// answer is the responder's reply to a challenge.
func answer(key, challenge []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(challenge)
	return m.Sum(nil)[:probeMsgLen]
}

// kharejEcho makes sure the first forward's target answers. ok=false when the
// responder could not be started and the port is not simply in use.
func kharejEcho(tc catalog.TunnelConfig) (string, bool, error) {
	return startKharejEcho(context.Background(), tc, echoLifetime)
}

// startKharejEcho starts nothing once ctx is over: whoever ended it has
// stopped the responders already.
func startKharejEcho(ctx context.Context, tc catalog.TunnelConfig, life time.Duration) (string, bool, error) {
	fs, err := forwardsOf(tc)
	if err != nil {
		return "", false, err
	}
	host := targetHost(tc)
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return "target " + host + " is not local; the far end cannot be verified", false, nil
	}
	addr := net.JoinHostPort(host, strconv.Itoa(fs[0].Target))
	key := probeKey(tc)
	tcpErr, udpErr := startTCPEcho(ctx, addr, key, life), startUDPEcho(ctx, addr, key, life)
	switch {
	case tcpErr == nil && udpErr == nil:
		return "probe responder on " + addr, true, nil
	case tcpErr == nil:
		return "probe responder on " + addr + " (tcp only; udp port in use)", true, nil
	case udpErr == nil:
		return "probe responder on " + addr + " (udp only; tcp port in use)", true, nil
	case isAddrInUse(tcpErr):
		return "target " + addr + " is in use by its service; the far end cannot be verified", false, nil
	}
	return "", false, fmt.Errorf("could not start the probe responder on %s: %v", addr, tcpErr)
}

func isAddrInUse(err error) bool { return errors.Is(err, syscall.EADDRINUSE) }

func startTCPEcho(ctx context.Context, addr string, key []byte, life time.Duration) error {
	id, trial := "tcp "+addr, life > echoLifetime
	echoMu.Lock()
	defer echoMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if claim(id, key, trial) {
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	stop := func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns { // accepted sockets end with the responder too
			_ = c.Close()
		}
		mu.Unlock()
	}
	deadline := time.Now().Add(life)
	timer := time.AfterFunc(life, stop)
	me := &responder{key: key, trial: trial, stop: stop}
	echoes.Store(id, me)
	go func() {
		defer echoes.CompareAndDelete(id, me)
		defer timer.Stop()
		defer stop()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if len(conns) >= echoMaxConns {
				mu.Unlock()
				_ = c.Close()
				continue
			}
			conns[c] = struct{}{}
			mu.Unlock()
			go func() {
				defer func() { mu.Lock(); delete(conns, c); mu.Unlock(); _ = c.Close() }()
				_ = c.SetDeadline(deadline)
				buf := make([]byte, probeMsgLen)
				for first := true; ; first = false {
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					// The hub's speed test reaches this port through the tunnel
					// too; a probe challenge is random and never starts so.
					if first && speedtest.IsSpeedRequest(buf) {
						speedtest.Serve(prefixedConn{Conn: c, r: io.MultiReader(bytes.NewReader(buf), c)})
						return
					}
					if _, err := c.Write(answer(key, buf)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return nil
}

func startUDPEcho(ctx context.Context, addr string, key []byte, life time.Duration) error {
	id, trial := "udp "+addr, life > echoLifetime
	echoMu.Lock()
	defer echoMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if claim(id, key, trial) {
		return nil
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	me := &responder{key: key, trial: trial, stop: func() { _ = pc.Close() }}
	echoes.Store(id, me)
	go func() {
		defer echoes.CompareAndDelete(id, me)
		defer pc.Close()
		_ = pc.SetDeadline(time.Now().Add(life))
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n == probeMsgLen {
				_, _ = pc.WriteTo(answer(key, buf[:n]), from)
			}
		}
	}()
	return nil
}

// iranProbe sends challenges through the first forwarded port and reports the
// median round trip and the share of rounds without a valid answer.
func iranProbe(ctx context.Context, tc catalog.TunnelConfig) (rtt float64, loss float64, detail string, ok bool) {
	rtts, loss, detail := iranRounds(ctx, tc, probeCount, nil)
	if len(rtts) == 0 {
		return 0, loss, detail, false
	}
	return median(rtts), loss, detail, true
}

// iranRounds runs count rounds over TCP, or over UDP if that fails. warmup
// nil is the plain test's patience.
func iranRounds(ctx context.Context, tc catalog.TunnelConfig, count int, warmup []time.Duration) (rtts []float64, loss float64, detail string) {
	fs, err := forwardsOf(tc)
	if err != nil {
		return nil, 0, err.Error()
	}
	key := probeKey(tc)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fs[0].Listen))
	for _, network := range []string{"tcp", "udp"} {
		if ctx.Err() != nil {
			break
		}
		if rtts, lost := probeRounds(ctx, addr, network, key, count, warmup); len(rtts) > 0 {
			return rtts, lost, network + " probe through port " + strconv.Itoa(fs[0].Listen)
		}
	}
	return nil, 100, fmt.Sprintf("no answer from the far end through port %d yet (tcp and udp)", fs[0].Listen)
}

func probeRounds(ctx context.Context, addr, network string, key []byte, count int, warmup []time.Duration) ([]float64, float64) {
	c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, 100
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() }) // cancellation ends the I/O at once
	defer stop()
	var rtts []float64
	msg, buf := make([]byte, probeMsgLen), make([]byte, 512)
	// One uncounted warm-up round: the first exchange through a tool also sets
	// up its inner connection (Xray reverse, udp2raw handshake), so timing it
	// would report setup time as loss. A dead TCP path fails here. UDP gets a
	// few tries: datagrams sent before a tool's handshake finishes are dropped.
	// A plain UDP test counts its rounds even after silent tries.
	giveUp := network == "tcp" || warmup != nil
	if warmup == nil {
		if warmup = tcpWarmup; network == "udp" {
			warmup = udpWarmup
		}
	}
	warm := false
	for i := 0; i < len(warmup) && !warm && ctx.Err() == nil; i++ {
		warm = probeRound(c, network, key, msg, buf, warmup[i])
	}
	if !warm && giveUp {
		return nil, 100
	}
	for i := 0; i < count && ctx.Err() == nil; i++ {
		start := time.Now()
		if probeRound(c, network, key, msg, buf, 2*time.Second) {
			rtts = append(rtts, float64(time.Since(start).Microseconds())/1000)
		} else if network == "tcp" {
			break // a TCP stream that lost sync is useless for further rounds
		}
	}
	return rtts, 100 * float64(count-len(rtts)) / float64(count)
}

// probeRound sends a random challenge and checks the keyed answer.
func probeRound(c net.Conn, network string, key, msg, buf []byte, limit time.Duration) bool {
	_, _ = rand.Read(msg)
	_ = c.SetDeadline(time.Now().Add(limit))
	if _, err := c.Write(msg); err != nil {
		return false
	}
	var got []byte
	if network == "udp" {
		n, err := c.Read(buf)
		if err != nil {
			return false
		}
		got = buf[:n]
	} else {
		if _, err := io.ReadFull(c, buf[:probeMsgLen]); err != nil {
			return false
		}
		got = buf[:probeMsgLen]
	}
	return hmac.Equal(got, answer(key, msg))
}

// testAddon is the node half of an add-on tunnel test (see the file comment).
func testAddon(ctx context.Context, tc catalog.TunnelConfig, service string) control.TestResult {
	res := control.TestResult{Name: tc.Name}
	if service != "active" {
		res.Detail = "add-on service " + service
		return res
	}
	if tc.Role == "kharej" {
		detail, ok, err := kharejEcho(tc)
		if err != nil {
			res.Detail = err.Error()
			return res
		}
		res.OK, res.Detail = ok, detail
		return res
	}
	r := control.TestResult{Name: tc.Name}
	r.RTTms, r.Loss, r.Detail, r.OK = iranProbe(ctx, tc)
	if ctx.Err() != nil && !r.OK {
		r.Detail = "test timed out"
	}
	return r
}

func median(v []float64) float64 {
	s := append([]float64(nil), v...)
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	if len(s)%2 == 0 {
		return (s[len(s)/2-1] + s[len(s)/2]) / 2
	}
	return s[len(s)/2]
}
