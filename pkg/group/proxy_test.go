package group

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// echoServer starts a TCP echo endpoint and returns its address and a stop func.
func echoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close(); <-done }
}

func echoUDP(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, src, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], src)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close(); <-done }
}

func startGroup(t *testing.T, cfg Config) *Runner {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r, err := Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// roundTrip opens one connection to the group and echoes a message through it.
func roundTrip(t *testing.T, addr, msg string) error {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		return err
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != msg {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
	return nil
}

// TestProxyRelaysThroughAMember is the baseline: the group is a transparent pipe.
func TestProxyRelaysThroughAMember(t *testing.T) {
	a, stopA := echoServer(t)
	defer stopA()

	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members: []Member{{Name: "a", Addr: a}},
	})
	if err := roundTrip(t, r.Addr().String(), "hello"); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if got := r.Stats().Healthy; got != 1 {
		t.Fatalf("healthy = %d, want 1", got)
	}
}

// TestProxyFailsOverToTheOtherLocation is the whole point: a location dies and
// new connections land on a surviving one without operator action.
func TestProxyFailsOverToTheOtherLocation(t *testing.T) {
	a, stopA := echoServer(t)
	b, stopB := echoServer(t)
	defer stopB()

	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		// Probe disabled: this test drives health from real traffic, which is
		// what happens to an active member.
		Members: []Member{{Name: "a", Addr: a}, {Name: "b", Addr: b}},
	})
	addr := r.Addr().String()
	if err := roundTrip(t, addr, "one"); err != nil {
		t.Fatalf("before failover: %v", err)
	}

	// The primary location goes away.
	stopA()

	// Two dial failures demote it; each attempt may surface an error to the
	// client, which is expected and is why clients reconnect.
	for i := 0; i < 2; i++ {
		_ = roundTrip(t, addr, "dead")
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		err := roundTrip(t, addr, "two")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("traffic never moved to the surviving member: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	st := r.Stats()
	if st.Healthy != 1 {
		t.Fatalf("healthy = %d, want 1 (one member demoted)", st.Healthy)
	}
	for _, m := range st.Members {
		if m.Name == "a" && m.Up {
			t.Fatal("dead member still reported up")
		}
	}
}

// TestActiveProbeDemotesAStandbyWithNoTraffic covers the failover blind spot:
// a standby carries no traffic, so only an active probe can notice it died.
func TestActiveProbeDemotesAStandbyWithNoTraffic(t *testing.T) {
	a, stopA := echoServer(t)
	b, stopB := echoServer(t)
	defer stopB()

	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members:      []Member{{Name: "a", Addr: a}, {Name: "b", Addr: b}},
		ProbeEvery:   100 * time.Millisecond,
		ProbeTimeout: 300 * time.Millisecond,
	})

	stopA() // a is standby and receives nothing

	deadline := time.Now().Add(6 * time.Second)
	for {
		if r.bal.Healthy() == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("probe never demoted the dead standby (healthy=%d)", r.bal.Healthy())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := roundTrip(t, r.Addr().String(), "still serving"); err != nil {
		t.Fatalf("after demotion: %v", err)
	}
}

// TestProxyProtocolCarriesTheRealClientAddress proves the Xray panel on the far
// side can still see and log the true client IP.
func TestProxyProtocolCarriesTheRealClientAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type result struct {
		sig   []byte
		ver   byte
		fam   byte
		bytes int
		srcIP net.IP
		srcPt int
		body  string
	}
	gotCh := make(chan result, 1)

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		hdr := make([]byte, 16)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[14:16]))
		rest := make([]byte, n)
		if _, err := io.ReadFull(c, rest); err != nil {
			return
		}
		body := make([]byte, 5)
		_, _ = io.ReadFull(c, body)
		gotCh <- result{
			sig: hdr[0:12], ver: hdr[12], fam: hdr[13], bytes: n,
			srcIP: net.IP(rest[0:4]), srcPt: int(binary.BigEndian.Uint16(rest[8:10])),
			body: string(body),
		}
	}()

	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members:           []Member{{Name: "a", Addr: ln.Addr().String()}},
		SendProxyProtocol: true,
	})

	c, err := net.DialTimeout("tcp", r.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()

	select {
	case got := <-gotCh:
		if string(got.sig) != string(proxyV2Signature) {
			t.Fatalf("signature = %x", got.sig)
		}
		if got.ver != 0x21 {
			t.Fatalf("version/command = %#x, want 0x21 (v2 PROXY)", got.ver)
		}
		if got.fam != 0x11 {
			t.Fatalf("family = %#x, want 0x11 (IPv4 STREAM)", got.fam)
		}
		if got.bytes != 12 {
			t.Fatalf("address block = %d bytes, want 12 for IPv4", got.bytes)
		}
		if !got.srcIP.IsLoopback() {
			t.Fatalf("source IP = %v, want the client's loopback address", got.srcIP)
		}
		if got.srcPt == 0 {
			t.Fatal("source port was not carried")
		}
		if got.body != "hello" {
			t.Fatalf("payload after the header = %q, want hello", got.body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("member never received a PROXY v2 header")
	}
}

// TestUDPIsRelayed keeps the datagram path honest for QUIC/DNS style services.
func TestUDPIsRelayed(t *testing.T) {
	addr, stop := echoUDP(t)
	defer stop()

	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members: []Member{{Name: "a", Addr: addr}},
	})

	c, err := net.Dial("udp", r.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("datagram")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "datagram" {
		t.Fatalf("echo = %q", buf[:n])
	}
}

// TestNoHealthyMemberFailsFast checks a user is not left hanging when every
// location is down.
func TestNoHealthyMemberFailsFast(t *testing.T) {
	a, stopA := echoServer(t)
	b, stopB := echoServer(t)
	r := startGroup(t, Config{
		Name: "g", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members: []Member{{Name: "a", Addr: a}, {Name: "b", Addr: b}},
	})
	stopA()
	stopB()
	for i := 0; i < 4; i++ {
		_ = roundTrip(t, r.Addr().String(), "x")
	}
	if r.bal.Healthy() != 0 {
		t.Fatalf("healthy = %d, want 0", r.bal.Healthy())
	}
	if _, err := r.bal.Pick("", time.Now()); err == nil {
		t.Fatal("Pick succeeded with no healthy member")
	}
}

func TestParseListenRejectsGarbage(t *testing.T) {
	if _, err := ParseListen("443"); err == nil {
		t.Fatal("accepted a bare port as listen address")
	}
	if _, err := ParseListen("0.0.0.0:443"); err != nil {
		t.Fatalf("rejected a valid address: %v", err)
	}
	if _, err := parsePort("70000"); err == nil {
		t.Fatal("accepted an out-of-range port")
	}
	if _, err := parsePort("443"); err != nil {
		t.Fatalf("rejected port 443: %v", err)
	}
	if _, err := ParseListen("nope"); err == nil || !strings.Contains(err.Error(), "host:port") {
		t.Fatalf("unhelpful listen error: %v", err)
	}
}
