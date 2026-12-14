package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"meshgate/pkg/addon"
	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
)

// Add-on tunnels are port forwards with no interface to ping, so they are
// tested end to end: the Kharej side briefly answers on the forwarded target
// with an echo (only when nothing else uses that port, and only on a loopback
// target), and the Iran side sends data through the forwarded port and times
// the replies. TCP first; UDP for UDP-only tools.

const echoLifetime = 90 * time.Second

var echoes sync.Map // "tcp|udp host:port" -> struct{} while an echo is up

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

// kharejEcho makes sure the first forward's target answers. A target already
// served by something else is left alone: that service answers instead.
func kharejEcho(tc catalog.TunnelConfig) (string, error) {
	fs, err := forwardsOf(tc)
	if err != nil {
		return "", err
	}
	host := targetHost(tc)
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return "target " + host + " is not local; the Iran side tests the connection only", nil
	}
	addr := net.JoinHostPort(host, strconv.Itoa(fs[0].Target))
	started := ""
	if err := startTCPEcho(addr); err == nil {
		started += " tcp"
	}
	if err := startUDPEcho(addr); err == nil {
		started += " udp"
	}
	if started == "" {
		return "target " + addr + " is in use; its service answers the test", nil
	}
	return "echo on " + addr + started, nil
}

func startTCPEcho(addr string) error {
	if _, busy := echoes.Load("tcp " + addr); busy {
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	echoes.Store("tcp "+addr, struct{}{})
	go func() {
		defer echoes.Delete("tcp " + addr)
		time.AfterFunc(echoLifetime, func() { _ = ln.Close() })
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				buf := make([]byte, 512)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return nil
}

func startUDPEcho(addr string) error {
	if _, busy := echoes.Load("udp " + addr); busy {
		return nil
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	echoes.Store("udp "+addr, struct{}{})
	go func() {
		defer echoes.Delete("udp " + addr)
		_ = pc.SetDeadline(time.Now().Add(echoLifetime))
		defer pc.Close()
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return nil
}

// iranProbe sends a few rounds through the first forwarded port and reports
// the median round trip and the share of rounds that got no answer.
func iranProbe(tc catalog.TunnelConfig) (rtt float64, loss float64, detail string, ok bool) {
	fs, err := forwardsOf(tc)
	if err != nil {
		return 0, 0, err.Error(), false
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fs[0].Listen))
	if rtts, lost := probeRounds(addr, "tcp"); len(rtts) > 0 {
		return median(rtts), lost, "tcp echo through port " + strconv.Itoa(fs[0].Listen), true
	}
	if rtts, lost := probeRounds(addr, "udp"); len(rtts) > 0 {
		return median(rtts), lost, "udp echo through port " + strconv.Itoa(fs[0].Listen), true
	}
	return 0, 100, fmt.Sprintf("no echo through port %d yet (tcp and udp)", fs[0].Listen), false
}

const probeCount = 5

func probeRounds(addr, network string) ([]float64, float64) {
	c, err := net.DialTimeout(network, addr, 3*time.Second)
	if err != nil {
		return nil, 100
	}
	defer c.Close()
	var rtts []float64
	msg, buf := make([]byte, 32), make([]byte, 64)
	// One uncounted warm-up round: the first exchange through a tool also sets
	// up its inner connection (Xray reverse, udp2raw handshake), so timing it
	// would report setup time as loss. A dead TCP path fails here.
	if !echoRound(c, network, msg, buf, 5*time.Second) && network == "tcp" {
		return nil, 100
	}
	for i := 0; i < probeCount; i++ {
		start := time.Now()
		if echoRound(c, network, msg, buf, 2*time.Second) {
			rtts = append(rtts, float64(time.Since(start).Microseconds())/1000)
		} else if network == "tcp" {
			break // a TCP stream that lost sync is useless for further rounds
		}
	}
	return rtts, 100 * float64(probeCount-len(rtts)) / probeCount
}

// echoRound sends a random message and reports whether it came back intact.
func echoRound(c net.Conn, network string, msg, buf []byte, limit time.Duration) bool {
	_, _ = rand.Read(msg)
	_ = c.SetDeadline(time.Now().Add(limit))
	if _, err := c.Write(msg); err != nil {
		return false
	}
	got := 0
	for got < len(msg) {
		n, err := c.Read(buf[got:])
		got += n
		if err != nil || network == "udp" {
			break
		}
	}
	return got >= len(msg) && bytes.Equal(buf[:len(msg)], msg)
}

// testAddon is the node half of an add-on tunnel test (see the file comment).
func testAddon(ctx context.Context, tc catalog.TunnelConfig, service string) control.TestResult {
	res := control.TestResult{Name: tc.Name}
	if service != "active" {
		res.Detail = "add-on service " + service
		return res
	}
	if tc.Role == "kharej" {
		detail, err := kharejEcho(tc)
		if err != nil {
			res.Detail = err.Error()
			return res
		}
		res.OK, res.Detail = true, detail
		return res
	}
	done := make(chan control.TestResult, 1)
	go func() {
		r := control.TestResult{Name: tc.Name}
		r.RTTms, r.Loss, r.Detail, r.OK = iranProbe(tc)
		done <- r
	}()
	select {
	case r := <-done:
		return r
	case <-ctx.Done():
		res.Detail = "test timed out"
		return res
	}
}

func median(v []float64) float64 {
	s := append([]float64(nil), v...)
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	return s[len(s)/2]
}
