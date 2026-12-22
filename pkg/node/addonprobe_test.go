package node

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"meshgate/pkg/catalog"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// tcpForwarder stands in for an add-on: it listens on the Iran-side forwarded
// port and carries each connection to the Kharej-side target. With dead=true
// it accepts but carries nothing (a tool whose transport is down).
func tcpForwarder(t *testing.T, listen, target int, dead bool) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listen)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if dead {
				t.Cleanup(func() { c.Close() })
				continue
			}
			go func() {
				defer c.Close()
				u, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(target)))
				if err != nil {
					return
				}
				defer u.Close()
				go io.Copy(u, c)
				io.Copy(c, u)
			}()
		}
	}()
}

func udpForwarder(t *testing.T, listen, target int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listen)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	up, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(target)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	var client atomic.Value // net.Addr, shared by both directions
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			client.Store(from)
			_, _ = up.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 512)
		for {
			n, err := up.Read(buf)
			if err != nil {
				return
			}
			if c, ok := client.Load().(net.Addr); ok {
				_, _ = pc.WriteTo(buf[:n], c)
			}
		}
	}()
}

func pair(listen, target int) (kharej, iran catalog.TunnelConfig) {
	ports := []string{strconv.Itoa(listen) + "=" + strconv.Itoa(target)}
	k := catalog.TunnelConfig{Name: "t", Role: "kharej", Method: "rathole", Token: strings.Repeat("ab", 32), Ports: ports}
	i := k
	i.Role = "iran"
	return k, i
}

func TestAddonProbePassesOnlyThroughAWorkingForward(t *testing.T) {
	ctx := context.Background()
	listen, target := freePort(t), freePort(t)
	k, i := pair(listen, target)
	if d, ok, err := kharejEcho(k); err != nil || !ok {
		t.Fatalf("responder: %q %v %v", d, ok, err)
	}
	tcpForwarder(t, listen, target, false)
	if rtt, loss, d, ok := iranProbe(ctx, i); !ok || loss != 0 || rtt <= 0 || !strings.Contains(d, "tcp") {
		t.Fatalf("working forward: ok=%v rtt=%v loss=%v %q", ok, rtt, loss, d)
	}

	// The tool accepts on the Iran side but its transport is down.
	l2, t2 := freePort(t), freePort(t)
	k2, i2 := pair(l2, t2)
	if _, ok, _ := kharejEcho(k2); !ok {
		t.Fatal("responder 2")
	}
	tcpForwarder(t, l2, t2, true)
	if _, loss, _, ok := iranProbe(ctx, i2); ok || loss != 100 {
		t.Fatalf("dead transport passed: ok=%v loss=%v", ok, loss)
	}

	// An unrelated plain echo service on the target must not pass: only this
	// tunnel's keyed responder answers correctly.
	l3, t3 := freePort(t), freePort(t)
	_, i3 := pair(l3, t3)
	plain, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(t3)))
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	go func() {
		for {
			c, err := plain.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	tcpForwarder(t, l3, t3, false)
	if _, _, _, ok := iranProbe(ctx, i3); ok {
		t.Fatal("an unrelated echo service passed the probe")
	}
	// ...and the Kharej side says the busy TCP target cannot be verified (UDP
	// still can be, through tools that carry UDP).
	k3 := i3
	k3.Role = "kharej"
	if d, ok, err := kharejEcho(k3); err != nil || !ok || !strings.Contains(d, "tcp port in use") {
		t.Fatalf("busy target: %q %v %v", d, ok, err)
	}
}

func TestAddonProbeFallsBackToUDP(t *testing.T) {
	listen, target := freePort(t), freePort(t)
	_, i := pair(listen, target)
	if err := startUDPEcho(context.Background(), net.JoinHostPort("127.0.0.1", strconv.Itoa(target)), probeKey(i), time.Minute); err != nil {
		t.Fatal(err)
	}
	udpForwarder(t, listen, target)
	if _, _, d, ok := iranProbe(context.Background(), i); !ok || !strings.Contains(d, "udp") {
		t.Fatalf("udp probe: ok=%v %q", ok, d)
	}
}

func TestProbeResponderEndsAcceptedConnectionsAtItsDeadline(t *testing.T) {
	p := freePort(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
	if err := startTCPEcho(context.Background(), addr, []byte("k"), 300*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("read data from an idle responder")
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("accepted connection outlived the responder by %v", waited)
	}
}

func TestProbeStopsWhenCanceled(t *testing.T) {
	listen, target := freePort(t), freePort(t)
	_, i := pair(listen, target)
	tcpForwarder(t, listen, target, true) // accepts, never answers
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, _, _, ok := iranProbe(ctx, i); ok {
		t.Fatal("silent forward passed")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("probe ran %v after its context was canceled", d)
	}
}

func TestProbeRefusesNonLocalTargets(t *testing.T) {
	tc := catalog.TunnelConfig{Name: "t", Role: "kharej", Method: "rathole", ForwardHost: "192.0.2.9", Ports: []string{"9"}}
	if d, ok, err := kharejEcho(tc); err != nil || ok || !strings.Contains(d, "not local") {
		t.Fatalf("remote target: %q %v %v", d, ok, err)
	}
}

func TestMedianAveragesTheMiddlePair(t *testing.T) {
	if m := median([]float64{4, 1, 3, 2}); m != 2.5 {
		t.Fatalf("median = %v", m)
	}
}

// Forge re-review A: a responder left by another tunnel on the same target
// must not make this tunnel's Kharej side report OK while answering with the
// other tunnel's key.
func TestResponderOfAnotherTunnelIsReplaced(t *testing.T) {
	listen, target := freePort(t), freePort(t)
	k, i := pair(listen, target)
	other := k
	other.Token = strings.Repeat("cd", 32)
	if _, ok, err := kharejEcho(other); err != nil || !ok {
		t.Fatal("first responder")
	}
	if _, ok, err := kharejEcho(k); err != nil || !ok {
		t.Fatalf("second tunnel: ok=%v err=%v", ok, err)
	}
	tcpForwarder(t, listen, target, false)
	if _, _, d, ok := iranProbe(context.Background(), i); !ok {
		t.Fatalf("probe answered with the other tunnel's key: %q", d)
	}
}
