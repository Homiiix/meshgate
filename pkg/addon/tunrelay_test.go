package addon

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// A TUN tool sends traffic to the Kharej-side TUN address, not loopback.
// startTunRelays must make a loopback-only target reachable there for TCP and
// UDP, and must stop cleanly without leaving listeners behind.
func TestTunRelaysReachLoopbackTarget(t *testing.T) {
	// Target TCP and UDP echo on the same free loopback port.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	targetPort := tcpLn.Addr().(*net.TCPAddr).Port
	tcpDone := make(chan struct{})
	go func() {
		defer close(tcpDone)
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4)
				if _, err := io.ReadFull(c, buf); err == nil {
					_, _ = c.Write([]byte("pong"))
				}
			}()
		}
	}()

	udpPC, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(targetPort))
	if err != nil {
		t.Fatalf("udp target bind: %v", err)
	}
	defer udpPC.Close()
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpPC.WriteTo(buf[:n], from)
		}
	}()

	// Pick a free listen port on 127.0.0.2 (loopback alias, stands in for TUN IP).
	probe, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 is not bindable here: %v", err)
	}
	listenPort := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	stop := startTunRelays("127.0.0.2", "127.0.0.1", []Forward{{Listen: listenPort, Target: targetPort}})
	defer stop()
	addr := net.JoinHostPort("127.0.0.2", strconv.Itoa(listenPort))

	var c net.Conn
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err = net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tcp relay never came up on %s: %v", addr, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "pong" {
		t.Fatalf("tcp relay answer = %q, %v", got, err)
	}

	uc, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := uc.Write([]byte("udp-ping")); err != nil {
		t.Fatal(err)
	}
	ub := make([]byte, 64)
	n, err := uc.Read(ub)
	if err != nil || string(ub[:n]) != "udp-ping" {
		t.Fatalf("udp relay answer = %q, %v", ub[:n], err)
	}
}

func TestTunRelayLeavesExistingListenerAlone(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	// Target already owns the TUN IP port: the relay must not fight it.
	stop := startTunRelays("127.0.0.1", "127.0.0.1", []Forward{{Listen: port, Target: port}})
	stop()
	if _, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err != nil {
		t.Fatalf("existing listener was disturbed: %v", err)
	}
}
